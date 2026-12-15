"""Decompression for CE ROM module sections (LZX) and IMGFS data (XPRESS LZ77).

Windows CE uses two LZ77 variants, both MSB-first:

  1) ROM section compression (CeCompress / DecompressBinaryBlock):
     Extended match lengths use a full byte, no nibble sharing.
     Used for compressed XIP module sections (flag 0x2000 in o32_rom).

  2) IMGFS XPRESS compression:
     Extended match lengths use nibble-sharing - consecutive extended
     matches alternate low/high nibbles of a shared byte.
     Used for file data chunks inside IMGFS.

LZX (variant 1's actual format inside .text/.rdata of XIP modules) is
delegated to the `wince_decompr` submodule; the LZ77 implementation below
is only used for IMGFS XPRESS.
"""

import io
import struct

from wince_decompr.wincedecompr import CEDecompressROM as _lzx_decompress_rom
from wince_decompr.wincedecompr import LZXDecoder as _LZXDecoder


def _lz77_core(src, out_size, nibble_sharing):
    """Core LZ77 decompressor for both CE variants.

    Flag bits are processed MSB-first (bit 31 -> 0).
    Match descriptor: offset = (val >> 3) + 1, base_len = val & 7.
    If base_len == 7, an extended length follows.
    """
    slen = len(src)
    dst = bytearray(out_size)
    si = 0
    di = 0
    nibble_idx = 0  # only used when nibble_sharing is True

    while si < slen and di < out_size:
        if si + 4 > slen:
            break
        flags = struct.unpack_from('<I', src, si)[0]
        si += 4

        for bit in range(31, -1, -1):
            if si >= slen or di >= out_size:
                break

            if not (flags & (1 << bit)):
                # Literal byte
                dst[di] = src[si]
                si += 1
                di += 1
            else:
                # Match reference
                if si + 2 > slen:
                    return bytes(dst[:di])
                val = struct.unpack_from('<H', src, si)[0]
                si += 2
                match_off = (val >> 3) + 1
                match_len = val & 7

                if match_len == 7:
                    if nibble_sharing:
                        # Nibble-sharing: alternate low/high nibbles
                        if nibble_idx == 0:
                            if si >= slen:
                                return bytes(dst[:di])
                            nibble_idx = si
                            match_len = src[si] & 0x0F
                            si += 1
                        else:
                            match_len = src[nibble_idx] >> 4
                            nibble_idx = 0
                    else:
                        # Full byte extension
                        if si >= slen:
                            return bytes(dst[:di])
                        match_len = src[si]
                        si += 1

                    if match_len == 15:
                        if si >= slen:
                            return bytes(dst[:di])
                        match_len = src[si]
                        si += 1
                        if match_len == 255:
                            if si + 2 > slen:
                                return bytes(dst[:di])
                            match_len = struct.unpack_from('<H', src, si)[0]
                            si += 2
                            if match_len == 0:
                                if si + 4 > slen:
                                    return bytes(dst[:di])
                                match_len = struct.unpack_from('<I', src, si)[0]
                                si += 4
                            if match_len < 22:
                                return bytes(dst[:di])
                            match_len -= 22
                        match_len += 15
                    match_len += 7

                match_len += 3
                copy_from = di - match_off

                if copy_from >= 0 and copy_from + match_len <= di:
                    end = min(di + match_len, out_size)
                    n = end - di
                    dst[di:end] = dst[copy_from:copy_from + n]
                    di = end
                else:
                    for _ in range(match_len):
                        if di >= out_size:
                            break
                        p = copy_from
                        copy_from += 1
                        dst[di] = dst[p] if 0 <= p < di else 0
                        di += 1

    return bytes(dst[:di]) if di < out_size else bytes(dst)


def _ce3_bin_decompress_block(src, dst_max):
    """One inner block of the CE3 BIN compression scheme.

    Block format:
      flag byte: 8 tokens, LSB-first; bit 0 = literal, bit 1 = match.
      Literal: read 1 byte, write to output.
      Match: read 1 byte t. low = t & 0xF, high = (t >> 4) & 0xF.
        low == 1 -> short match: length=2, src_pos = di - high - 2.
        low == 0 -> long match : read b1, src_pos = (b1 << 4) | high
                                 (12-bit absolute output offset within block);
                                 read b2, length = b2 + 17.
        low >  1 -> medium match: read b1, src_pos = (b1 << 4) | high;
                                  length = low + 1 (3..16).
      Copy is byte-by-byte from absolute output position (RLE-safe overlap).
    """
    out = bytearray(dst_max)
    si = 0
    di = 0
    slen = len(src)
    while si < slen and di < dst_max:
        flag = src[si]; si += 1
        for bit in range(8):
            if si >= slen or di >= dst_max:
                break
            t = src[si]; si += 1
            if not (flag & (1 << bit)):
                out[di] = t
                di += 1
            else:
                low = t & 0xF
                high = (t >> 4) & 0xF
                if low == 1:
                    length = 2
                    src_pos = di - high - 2
                else:
                    if si >= slen:
                        return bytes(out[:di])
                    b = src[si]; si += 1
                    src_pos = (b << 4) | high
                    if low == 0:
                        if si >= slen:
                            return bytes(out[:di])
                        length = src[si] + 17; si += 1
                    else:
                        length = low + 1
                for k in range(length):
                    if di >= dst_max:
                        break
                    p = src_pos + k
                    # A match near a short final block can reference past the
                    # block's output bound; treat out-of-range as zero rather
                    # than indexing off the end.
                    out[di] = out[p] if 0 <= p < dst_max else 0
                    di += 1
    return bytes(out[:di])


CE3_BIN_BLOCK_BITS = (12, 11, 10)


def _ce3_bin_blocks(src, block_bits, strict):
    if len(src) < 3:
        return None
    uncomp_size = src[0] | (src[1] << 8) | (src[2] << 16)
    num_blocks = (uncomp_size >> block_bits) + 2
    if len(src) < 3 * num_blocks:
        return None
    block_size = 1 << block_bits
    out = bytearray()
    prev_end = 3 * num_blocks
    for i in range(1, num_blocks):
        end = src[i*3] | (src[i*3+1] << 8) | (src[i*3+2] << 16)
        if end > len(src) or end < prev_end:
            return None
        block_data = src[prev_end:end]
        want = min(uncomp_size - len(out), block_size)
        block_out = _ce3_bin_decompress_block(block_data, want)
        if strict and len(block_out) != want:
            return None
        out.extend(block_out)
        prev_end = end
    if strict and (prev_end != len(src) or len(out) != uncomp_size):
        return None
    return out


def ce3_bin_decompress(src, out_size):
    for block_bits in CE3_BIN_BLOCK_BITS:
        out = _ce3_bin_blocks(src, block_bits, strict=True)
        if out is not None:
            break
    else:
        out = _ce3_bin_blocks(src, CE3_BIN_BLOCK_BITS[0], strict=False)
        if out is None:
            return None
    if len(out) < out_size:
        out.extend(b'\x00' * (out_size - len(out)))
    return bytes(out[:out_size])


def ce_rom_decompress(src, out_size):
    """Decompress a CE ROM compressed section.

    Tries LZX first (CE 4+ ROMs). Falls back to the CE3 BIN scheme for older
    Pocket PC 2000 / CE 3 ROMs. Returns `out_size` bytes always (zero-padded
    on partial decompression or total failure) so callers don't need to
    handle short reads.
    """
    dcbuf = bytearray(out_size + 4096)
    try:
        rlen = _lzx_decompress_rom(bytes(src), len(src), dcbuf, out_size, 0, 1, 4096)
    except Exception:
        rlen = -1
    if rlen > 0:
        result = bytes(dcbuf[:rlen])
        if len(result) < out_size:
            result += b'\x00' * (out_size - len(result))
        return result
    ce3 = ce3_bin_decompress(src, out_size)
    if ce3 is not None:
        return ce3
    return b'\x00' * out_size  # fallback: zero-fill on failure


def xpress_decompress(src, out_size):
    """Decompress IMGFS XPRESS data (nibble-sharing extension)."""
    return _lz77_core(src, out_size, nibble_sharing=True)


def xpress_huffman_decompress(src, out_size):
    slen = len(src)
    out = bytearray()
    pos = 0

    while len(out) < out_size:
        if slen - pos < 256:
            return None

        lengths = [0] * 512
        for i in range(256):
            b = src[pos + i]
            lengths[2 * i] = b & 0x0F
            lengths[2 * i + 1] = b >> 4

        decode = []
        for bit_len in range(1, 16):
            count = 1 << (15 - bit_len)
            for sym in range(512):
                if lengths[sym] == bit_len:
                    decode.extend([sym] * count)
        if len(decode) != 32768:
            return None

        pos += 256
        if pos + 4 > slen:
            return None
        next_bits = int.from_bytes(src[pos:pos + 2], 'little') << 16
        next_bits |= int.from_bytes(src[pos + 2:pos + 4], 'little')
        pos += 4
        extra_bits = 16
        block_end = len(out) + 65536

        while len(out) < block_end and len(out) < out_size:
            sym = decode[next_bits >> 17]
            bit_len = lengths[sym]
            next_bits = (next_bits << bit_len) & 0xFFFFFFFF
            extra_bits -= bit_len
            if extra_bits < 0:
                if pos + 2 > slen:
                    return None
                next_bits |= int.from_bytes(src[pos:pos + 2], 'little') << -extra_bits
                next_bits &= 0xFFFFFFFF
                extra_bits += 16
                pos += 2

            if sym < 256:
                out.append(sym)
                continue

            sym -= 256
            match_len = sym & 0x0F
            off_bits = sym >> 4
            if match_len == 15:
                if pos >= slen:
                    return None
                match_len = src[pos]
                pos += 1
                if match_len == 255:
                    if pos + 2 > slen:
                        return None
                    match_len = int.from_bytes(src[pos:pos + 2], 'little')
                    pos += 2
                    if match_len < 15:
                        return None
                    match_len -= 15
                match_len += 15
            match_len += 3

            match_off = (next_bits >> (32 - off_bits)) if off_bits else 0
            match_off += 1 << off_bits
            next_bits = (next_bits << off_bits) & 0xFFFFFFFF
            extra_bits -= off_bits
            if extra_bits < 0:
                if pos + 2 > slen:
                    return None
                next_bits |= int.from_bytes(src[pos:pos + 2], 'little') << -extra_bits
                next_bits &= 0xFFFFFFFF
                extra_bits += 16
                pos += 2

            start = len(out) - match_off
            if start < 0:
                return None
            for i in range(match_len):
                out.append(out[start + i])

    return bytes(out[:out_size])


IMGFS_LZX_HEADER_BYTES = 8
IMGFS_LZX_WINDOW_BITS = 16


def imgfs_lzx_decompress(chunk, full_size):
    if len(chunk) < IMGFS_LZX_HEADER_BYTES:
        return None
    stream_bytes, output_bytes = struct.unpack_from('<II', chunk, 0)
    if stream_bytes + IMGFS_LZX_HEADER_BYTES != len(chunk) or output_bytes != full_size:
        return None
    out = io.BytesIO()
    try:
        status = _LZXDecoder(IMGFS_LZX_WINDOW_BITS).decompress(
            io.BytesIO(bytes(chunk[IMGFS_LZX_HEADER_BYTES:])), stream_bytes, out, full_size)
    except Exception:
        return None
    result = out.getvalue()
    return result if status == 0 and len(result) == full_size else None


def try_decompress(chunk, full_size, codec='xpress'):
    if len(chunk) == full_size:
        return chunk  # stored uncompressed
    if len(chunk) == 0:
        return None
    if codec == 'xpress_huffman':
        return xpress_huffman_decompress(chunk, full_size)
    if codec == 'lzx':
        return imgfs_lzx_decompress(chunk, full_size)
    result = xpress_decompress(chunk, full_size)
    if len(result) == full_size:
        return result
    return None


def ce1_lzw_decompress(src, out_size):
    CLEAR = 256
    width = 9
    mask = 511
    next_code = 257
    prefix = {}
    suffix = {}
    bitbuf = 0
    bitcnt = 0
    pos = 0
    n = len(src)

    def read_code():
        nonlocal bitbuf, bitcnt, pos
        while bitcnt < width:
            if pos >= n:
                return None
            bitbuf |= src[pos] << bitcnt
            bitcnt += 8
            pos += 1
        code = bitbuf & mask
        bitbuf >>= width
        bitcnt -= width
        return code

    out = bytearray()

    def emit(code):
        stack = []
        while code >= 257:
            stack.append(suffix[code])
            code = prefix[code]
        stack.append(code)
        stack.reverse()
        out.extend(stack)
        return stack[0]

    prev = None
    while len(out) < out_size:
        code = read_code()
        if code is None:
            break
        if code == CLEAR:
            width, mask, next_code, prev = 9, 511, 257, None
            continue
        if prev is None:
            emit(code)
            prev = code
            continue
        if code < next_code:
            first = emit(code)
        else:
            fb = prev
            while fb >= 257:
                fb = prefix[fb]
            stack = []
            c = prev
            while c >= 257:
                stack.append(suffix[c])
                c = prefix[c]
            stack.append(c)
            stack.reverse()
            out.extend(stack)
            out.append(fb)
            first = stack[0]
        if next_code < 4096:
            prefix[next_code] = prev
            suffix[next_code] = first
            old = next_code
            next_code += 1
            if old == mask and mask < 0xFFF:
                mask += next_code
                width += 1
        prev = code

    return bytes(out[:out_size])
