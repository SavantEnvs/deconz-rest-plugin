// Fuzz the DDF bundle (.ddb, RIFF) reader in device_ddf_bundle.cpp as the plugin drives it on an
// uploaded bundle (rest_ddf.cpp: IsValidDDFBundle, WriteBundleDescriptorToResponse) and when loading
// bundles (device_descriptions.cpp: DDFB content walk over EXTF chunks, DESC JSON through cj).
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <vector>
#include "deconz/u_bstream.h"
#include "deconz/u_sha256.h"
#include "device_ddf_bundle.h"
#include "json.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // rest_ddf.cpp rejects uploads above MAX_BUNDLE_SIZE before parsing.
    if (size > MAX_BUNDLE_SIZE)
        return -1;

    // own copy: the readers take a mutable buffer
    std::vector<unsigned char> buf(data, data + size);
    unsigned char *p = buf.empty() ? nullptr : buf.data();

    U_BStream bs;
    unsigned char sha256[U_SHA256_HASH_SIZE];
    unsigned chunkSize;

    U_bstream_init(&bs, p, (unsigned)size);
    if (IsValidDDFBundle(&bs, sha256) == 0)
        return 0;

    // device_descriptions.cpp bundle load
    U_bstream_init(&bs, p, (unsigned)size);
    if (DDFB_FindChunk(&bs, "RIFF", &chunkSize) == 0)
        return 0;
    if (DDFB_FindChunk(&bs, "DDFB", &chunkSize) == 0)
        return 0;
    unsigned ddfbOffset = bs.pos;
    unsigned ddfbSize = chunkSize;

    if (DDFB_FindChunk(&bs, "DESC", &chunkSize) == 0)
        return 0;

    {
        static cj_token tokens[2048];
        cj_ctx cj;
        char ibuf[512];
        cj_parse_init(&cj, (char*)&bs.data[bs.pos], chunkSize, tokens, sizeof(tokens) / sizeof(tokens[0]));
        cj_parse(&cj);
        if (cj.status == CJ_OK)
        {
            for (cj_size i = 0; i < cj.tokens_pos; i++)
                cj_copy_ref_utf8(&cj, ibuf, sizeof(ibuf), i);
            cj_value_ref(&cj, 0, "uuid");
        }
    }

    U_bstream_init(&bs, &p[ddfbOffset], ddfbSize);
    std::vector<DDFB_ExtfChunk> extfs;
    for (; bs.status == U_BSTREAM_OK;)
    {
        if (DDFB_IsChunk(&bs, "EXTF"))
        {
            DDFB_ExtfChunk extf;
            memset(&extf, 0, sizeof(extf));
            if (DDFB_ReadExtfChunk(&bs, &extf))
            {
                extfs.push_back(extf);
                continue;
            }
        }
        DDFB_SkipChunk(&bs);
    }

    // touch the referenced data like the loader does when it reads DDFC/SCJS files
    volatile unsigned sum = 0;
    for (const DDFB_ExtfChunk &e : extfs)
    {
        for (unsigned i = 0; i < e.pathLength; i++) sum += (unsigned char)e.path[i];
        for (unsigned i = 0; i < e.modificationTimeLength; i++) sum += (unsigned char)e.modificationTime[i];
        for (unsigned i = 0; i < e.fileSize; i++) sum += e.fileData[i];
    }

    char hash[65];
    memset(hash, 'a', 64); hash[64] = 0;
    DDFB_SanitizeBundleHashString(hash, 64);
    return 0;
}
