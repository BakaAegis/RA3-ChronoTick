/* RA3 release bootstrap, GPL-3.0-only. SHA-256 compression per FIPS 180-4. */
#include "release_pe.h"

static const DWORD round_k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static DWORD ror(DWORD x, unsigned n) { return (x >> n) | (x << (32 - n)); }

static void sha_block(DWORD h[8], const BYTE *block)
{
    DWORD w[64], a,b,c,d,e,f,g,z, t, u;
    unsigned i;
    for (i = 0; i < 16; ++i, block += 4)
        w[i] = (DWORD)block[0] << 24 | (DWORD)block[1] << 16 | (DWORD)block[2] << 8 | block[3];
    for (i = 16; i < 64; ++i) {
        t = w[i - 15]; u = w[i - 2];
        w[i] = w[i - 16] + (ror(t,7) ^ ror(t,18) ^ (t >> 3)) + w[i - 7]
             + (ror(u,17) ^ ror(u,19) ^ (u >> 10));
    }
    a=h[0]; b=h[1]; c=h[2]; d=h[3]; e=h[4]; f=h[5]; g=h[6]; z=h[7];
    for (i = 0; i < 64; ++i) {
        t = z + (ror(e,6) ^ ror(e,11) ^ ror(e,25)) + ((e & f) ^ (~e & g)) + round_k[i] + w[i];
        u = (ror(a,2) ^ ror(a,13) ^ ror(a,22)) + ((a & b) ^ (a & c) ^ (b & c));
        z=g; g=f; f=e; e=d+t; d=c; c=b; b=a; a=t+u;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=z;
}

static void sha256(const BYTE *data, DWORD size, char hash[65])
{
    DWORD h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    BYTE end[128] = {0};
    DWORD offset = 0, remaining, last, i;
    ULONGLONG bits = (ULONGLONG)size * 8;
    while (size - offset >= 64) {
        sha_block(h, data + offset);
        offset += 64;
    }
    remaining = size - offset;
    for (i = 0; i < remaining; ++i) end[i] = data[offset + i];
    end[remaining] = 0x80;
    last = remaining < 56 ? 64 : 128;
    for (i = 0; i < 8; ++i) { end[last - 1 - i] = (BYTE)bits; bits >>= 8; }
    sha_block(h, end);
    if (last == 128) sha_block(h, end + 64);
    for (i = 0; i < 64; ++i) hash[i] = "0123456789ABCDEF"[(h[i / 8] >> (28 - 4 * (i % 8))) & 15];
    hash[64] = 0;
}

DWORD release_image(const WCHAR *path, char hash[65])
{
    HANDLE file, mapping;
    LARGE_INTEGER size;
    const BYTE *data;
    lstrcpyA(hash, "unavailable");
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, 0, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, 0);
    if (file == INVALID_HANDLE_VALUE) return 0;
    if (GetFileSizeEx(file, &size) && size.QuadPart >= 0 && size.QuadPart <= 0x7fffffff) {
        if (!size.QuadPart) sha256(0, 0, hash);
        else {
            mapping = CreateFileMappingW(file, 0, PAGE_READONLY, 0, 0, 0);
            if (mapping) {
                data = (const BYTE *)MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
                if (data) {
                    sha256(data, size.LowPart, hash);
                    UnmapViewOfFile(data);
                }
                CloseHandle(mapping);
            }
        }
    }
    CloseHandle(file);
    if (!lstrcmpA(hash, "BBB20686222678209DD16F11FBD8F2025072FE3F2D851EECEFD83639C5AEC0FD") ||
        !lstrcmpA(hash, "CFCE08100E5BC7DC56254A7B9E05E3EC2444EACD46C8D468B97E5C77C6C3902D")) return 0xD398D;
#if defined(RA3_TURBO_LAN) || defined(RA3_LAN_HOLD) || defined(RA3_LAN_AUTO_TRIAL)
    if (!lstrcmpA(hash, "FE4723E235DB63CC7021C3743C793C8569716B000E0465A69B9E12162C9811B3")) return 0xD398D;
#endif
#ifdef RA3_V02_TURBO
    if (!lstrcmpA(hash, "419334D833C26AD2C19AA31EE3B5FE21DA7CFE1025BD682898E7582C406EEBC6")) return 0xD3CCD;
#endif
    if (!lstrcmpA(hash, "DC54C54AA40D48BF2605CD5616F01E19FB1B3859B9DBE03DFA6DC28E6921E4B0") ||
        !lstrcmpA(hash, "1CC9A1D6D5455FD2566B187EAA18E97D66C8E96A83DFEBBB90E122EC05B6F78D") ||
        !lstrcmpA(hash, "29AA6B66FC298188FA42DF7218A1DEA7E181A946A54D0D8841000906F9F4D98E")) return 0xD3CCD;
    return 0;
}
