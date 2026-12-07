// Known-answer tests over the code the fuzz targets reach: cj, the DDF bundle reader, Json::parse /
// Json::serialize and QHttpRequestHeader. Prints "PASS <name>" / "FAIL <name>" per check and a
// summary line "SELFTEST passed=<n> failed=<n>" that mayhem/test.sh parses.
#include <stdio.h>
#include <string.h>
#include <vector>
#include <QString>
#include <QVariant>
#include <QVariantMap>
#include <QVariantList>
#include "deconz/u_bstream.h"
#include "deconz/u_sha256.h"
#include "deconz/qhttprequest_compat.h"
#include "deconz/zcl.h"
#include <QDataStream>
#include "device_ddf_bundle.h"
#include "json.h"
#include "utils/scratchmem.h"

static int g_pass, g_fail;
#define CHECK(name, cond) do { if (cond) { g_pass++; printf("PASS %s\n", name); } \
                               else { g_fail++; printf("FAIL %s\n", name); } } while (0)

static void put4(std::vector<unsigned char> &v, const char *s) { v.insert(v.end(), s, s + 4); }
static void put32(std::vector<unsigned char> &v, unsigned x) { for (int i = 0; i < 4; i++) v.push_back((x >> (8 * i)) & 0xff); }
static void put16(std::vector<unsigned char> &v, unsigned x) { v.push_back(x & 0xff); v.push_back((x >> 8) & 0xff); }
static void chunk(std::vector<unsigned char> &v, const char *tag, const std::vector<unsigned char> &body)
{ put4(v, tag); put32(v, (unsigned)body.size()); v.insert(v.end(), body.begin(), body.end()); }

static void test_cj()
{
    const char *js = "{\"uuid\":\"abc\",\"n\":-42,\"d\":2.5,\"b\":true,\"z\":null,\"u\":\"\\u00e4x\",\"a\":[1,2]}";
    cj_token tok[64];
    cj_ctx ctx;
    cj_parse_init(&ctx, js, (cj_size)strlen(js), tok, 64);
    cj_parse(&ctx);
    CHECK("cj_parse_ok", ctx.status == CJ_OK);
    CHECK("cj_token_count", ctx.tokens_pos == 33);
    char buf[32] = {0};
    CHECK("cj_copy_value_uuid", cj_copy_value(&ctx, buf, sizeof(buf), 0, "uuid") == 1 && strcmp(buf, "abc") == 0);
    long l = 0; cj_token_ref r = cj_value_ref(&ctx, 0, "n");
    CHECK("cj_ref_to_long", r != CJ_INVALID_TOKEN_INDEX && cj_ref_to_long(&ctx, &l, r) && l == -42);
    double d = 0; r = cj_value_ref(&ctx, 0, "d");
    CHECK("cj_ref_to_double", cj_ref_to_double(&ctx, &d, r) && d == 2.5);
    int b = 0; r = cj_value_ref(&ctx, 0, "b");
    CHECK("cj_ref_to_boolean", cj_ref_to_boolean(&ctx, &b, r) && b == 1);
    r = cj_value_ref(&ctx, 0, "z");
    CHECK("cj_ref_to_null", cj_ref_to_null(&ctx, r) == 1);
    r = cj_value_ref(&ctx, 0, "u");
    CHECK("cj_copy_ref_utf8", cj_copy_ref_utf8(&ctx, buf, sizeof(buf), r) && strcmp(buf, "\xc3\xa4x") == 0);
    CHECK("cj_missing_key", cj_value_ref(&ctx, 0, "nope") == CJ_INVALID_TOKEN_INDEX);
    cj_parse_init(&ctx, "{\"a\":", 5, tok, 64);
    cj_parse(&ctx);
    CHECK("cj_reject_truncated", ctx.status != CJ_OK);
    cj_parse_init(&ctx, js, (cj_size)strlen(js), tok, 4);
    cj_parse(&ctx);
    CHECK("cj_tokens_exhausted", ctx.status != CJ_OK);
}

static void test_bundle()
{
    std::vector<unsigned char> desc;
    const char *dj = "{\"uuid\":\"0123456789abcdef0123456789abcdef\",\"version\":\"1\"}";
    desc.insert(desc.end(), dj, dj + strlen(dj));
    std::vector<unsigned char> extf;
    put4(extf, "DDFC"); put16(extf, 6); extf.insert(extf.end(), (const unsigned char*)"a.json", (const unsigned char*)"a.json" + 6);
    put16(extf, 4); extf.insert(extf.end(), (const unsigned char*)"2024", (const unsigned char*)"2024" + 4);
    put32(extf, 3); extf.insert(extf.end(), (const unsigned char*)"{x}", (const unsigned char*)"{x}" + 3);
    std::vector<unsigned char> ddfb_body;
    put4(ddfb_body, "DDFB");
    std::vector<unsigned char> inner;
    chunk(inner, "DESC", desc);
    chunk(inner, "EXTF", extf);
    std::vector<unsigned char> ddfb; chunk(ddfb, "DDFB", inner);
    std::vector<unsigned char> file; chunk(file, "RIFF", ddfb);

    U_BStream bs;
    unsigned char sha[U_SHA256_HASH_SIZE];
    U_bstream_init(&bs, file.data(), (unsigned)file.size());
    CHECK("ddfb_valid", IsValidDDFBundle(&bs, sha) == 1);
    unsigned char ref[U_SHA256_HASH_SIZE];
    U_Sha256(&file[8], (unsigned)ddfb.size(), ref);
    CHECK("ddfb_hash_over_ddfb_chunk", memcmp(sha, ref, sizeof(ref)) == 0);
    unsigned char abc[U_SHA256_HASH_SIZE];
    U_Sha256("abc", 3, abc);
    CHECK("sha256_abc_kat", abc[0] == 0xba && abc[1] == 0x78 && abc[31] == 0xad);

    unsigned sz;
    U_bstream_init(&bs, file.data(), (unsigned)file.size());
    DDFB_FindChunk(&bs, "RIFF", &sz);
    DDFB_FindChunk(&bs, "DDFB", &sz);
    U_bstream_init(&bs, &file[bs.pos], sz);
    int n = 0; DDFB_ExtfChunk e; memset(&e, 0, sizeof(e));
    for (; bs.status == U_BSTREAM_OK;)
    {
        if (DDFB_IsChunk(&bs, "EXTF") && DDFB_ReadExtfChunk(&bs, &e)) { n++; continue; }
        DDFB_SkipChunk(&bs);
    }
    CHECK("ddfb_extf_count", n == 1);
    CHECK("ddfb_extf_fields", strcmp(e.fileType, "DDFC") == 0 && e.pathLength == 6 && memcmp(e.path, "a.json", 6) == 0
          && e.fileSize == 3 && memcmp(e.fileData, "{x}", 3) == 0);

    std::vector<unsigned char> bad = file; bad[0] = 'X';
    U_bstream_init(&bs, bad.data(), (unsigned)bad.size());
    CHECK("ddfb_reject_bad_magic", IsValidDDFBundle(&bs, sha) == 0);
    char h[65]; memset(h, 'A', 64); h[64] = 0;
    CHECK("ddfb_sanitize_hash", DDFB_SanitizeBundleHashString(h, 64) && h[0] == 'a');
    h[3] = 'g';
    CHECK("ddfb_sanitize_hash_reject", !DDFB_SanitizeBundleHashString(h, 64));
}

static void test_json()
{
    bool ok = false;
    QVariant v = Json::parse(QString::fromUtf8("{\"on\": true, \"bri\": 254, \"name\": \"L\\u00e4mp\\n\", \"xy\": [0.5, -1e2], \"n\": null}"), ok);
    CHECK("json_parse_ok", ok && v.type() == QVariant::Map);
    QVariantMap m = v.toMap();
    CHECK("json_bool", m.value("on").toBool() == true);
    CHECK("json_number", m.value("bri").toDouble() == 254.0);
    CHECK("json_string_escape", m.value("name").toString() == QString::fromUtf8("L\xc3\xa4mp\n"));
    QVariantList xy = m.value("xy").toList();
    CHECK("json_array", xy.size() == 2 && xy[0].toDouble() == 0.5 && xy[1].toDouble() == -100.0);
    ok = true; Json::parse(QString::fromUtf8("{\"a\": [1, 2"), ok);
    CHECK("json_reject_truncated", !ok);
    QVariantMap out; out["a"] = 1; out["b"] = QString("x\"y");
    QVariantList lst; lst << true << QVariant();
    out["c"] = lst;
    QByteArray s = Json::serialize(out);
    CHECK("json_serialize", s == QByteArray("{\"a\":1,\"b\":\"x\\\"y\",\"c\":[true,null]}"));
    ok = false; QVariant rt = Json::parse(QString::fromUtf8(s), ok);
    CHECK("json_roundtrip", ok && rt.toMap().value("b").toString() == QString("x\"y"));
}

static void test_http()
{
    const char *raw = "PUT /api/38D7042DC3/lights/1/state HTTP/1.1\r\n"
                      "Content-Length: 12\r\n"
                      "Accept: vnd.ddel.v1\r\n"
                      "\r\n";
    QHttpRequestHeader hdr(raw, strlen(raw));
    CHECK("http_method", hdr.httpMethod() == HttpPut && hdr.method() == QLatin1String("PUT"));
    CHECK("http_path_count", hdr.pathComponentsCount() == 5);
    CHECK("http_path_at", hdr.pathAt(0) == QLatin1String("api") && hdr.pathAt(2) == QLatin1String("lights") && hdr.pathAt(4) == QLatin1String("state"));
    CHECK("http_content_length", hdr.contentLength() == 12);
    CHECK("http_header_value", hdr.hasKey(QLatin1String("Accept")) && hdr.value(QLatin1String("Accept")) == QLatin1String("vnd.ddel.v1"));
    CHECK("http_missing_key", !hdr.hasKey(QLatin1String("Origin")));
}

static void test_zcl()
{
    // Report Attributes: u8 0x0000=5, s16 0x0001=-100, char string 0x0005="abc"
    const char raw[] = "\x18\x2a\x0a" "\x00\x00\x20\x05" "\x01\x00\x29\x9c\xff" "\x05\x00\x42\x03" "abc";
    QByteArray asdu(raw, sizeof(raw) - 1);
    QDataStream stream(asdu);
    stream.setByteOrder(QDataStream::LittleEndian);
    deCONZ::ZclFrame f;
    f.readFromStream(stream);
    CHECK("zcl_frame_header", f.isProfileWideCommand() && f.commandId() == deCONZ::ZclReportAttributesId && f.sequenceNumber() == 0x2a);
    CHECK("zcl_frame_payload_size", f.payload().size() == 16);
    QDataStream ps(f.payload());
    ps.setByteOrder(QDataStream::LittleEndian);
    int n = 0; bool u8ok = false, s16ok = false, strok = false;
    while (!ps.atEnd())
    {
        quint16 id; quint8 type;
        ps >> id; ps >> type;
        deCONZ::ZclAttribute attr(id, type, QLatin1String(""), deCONZ::ZclRead, false);
        if (!attr.readFromStream(ps)) break;
        n++;
        if (id == 0x0000) u8ok = attr.numericValue().u8 == 5;
        if (id == 0x0001) s16ok = attr.numericValue().s16 == -100;
        if (id == 0x0005) strok = attr.toString() == QLatin1String("abc");
    }
    CHECK("zcl_attr_count", n == 3);
    CHECK("zcl_attr_u8", u8ok);
    CHECK("zcl_attr_s16", s16ok);
    CHECK("zcl_attr_string", strok);
}

int main()
{
    ScratchMemInit();
    deCONZ::ZclMemory zclMemory; // created once by the host application
    test_cj();
    test_bundle();
    test_json();
    test_http();
    test_zcl();
    printf("SELFTEST passed=%d failed=%d\n", g_pass, g_fail);
    return g_fail == 0 && g_pass > 0 ? 0 : 1;
}
