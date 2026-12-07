/* Fuzz the cj JSON tokenizer (cj/cj.c + cj/extra/*) the way the plugin uses it:
 * parse into a fixed token array, then read every token back with the copy/convert helpers. */
#include <stddef.h>
#include <stdint.h>
#include "cj/cj.h"

int cj_copy_ref_utf8(cj_ctx *ctx, char *buf, unsigned size, cj_token_ref ref);
int cj_ref_to_boolean(cj_ctx *ctx, int *result, cj_token_ref ref);
int cj_ref_to_double(cj_ctx *ctx, double *result, cj_token_ref ref);
int cj_ref_to_long(cj_ctx *ctx, long *result, cj_token_ref ref);
int cj_ref_to_null(cj_ctx *ctx, cj_token_ref ref);

static void walk(const uint8_t *data, size_t size, cj_token *tokens, cj_size ntokens)
{
    cj_ctx ctx;
    char buf[64];
    char big[1024];
    cj_size i;

    cj_parse_init(&ctx, (const char *)data, (cj_size)size, tokens, ntokens);
    cj_parse(&ctx);
    if (ctx.status != CJ_OK)
        return;

    for (i = 0; i < ctx.tokens_pos; i++) {
        int b; double d; long l;
        cj_copy_ref(&ctx, buf, sizeof(buf), i);
        cj_copy_ref(&ctx, big, sizeof(big), i);
        cj_copy_ref_utf8(&ctx, buf, sizeof(buf), i);
        cj_copy_ref_utf8(&ctx, big, sizeof(big), i);
        cj_ref_to_boolean(&ctx, &b, i);
        cj_ref_to_double(&ctx, &d, i);
        cj_ref_to_long(&ctx, &l, i);
        cj_ref_to_null(&ctx, i);
    }
    /* keys the DDF / bundle code looks up */
    cj_value_ref(&ctx, 0, "uuid");
    cj_value_ref(&ctx, 0, "schema");
    cj_copy_value(&ctx, buf, sizeof(buf), 0, "version");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static cj_token small[8];
    static cj_token large[2048];
    if (size > (1u << 20)) /* MAX_BUNDLE_SIZE, the largest buffer the plugin hands to cj */
        return -1;
    walk(data, size, small, 8);
    walk(data, size, large, 2048);
    return 0;
}
