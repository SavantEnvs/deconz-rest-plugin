// Fuzz the HTTP request header parser the REST API runs on every client request
// (deconz-lib qhttprequest_compat.cpp, QHttpRequestHeader(const char*, size_t)), then query it the
// way de_web_plugin.cpp / rest_*.cpp do.
#include <stddef.h>
#include <stdint.h>
#include <QString>
#include "deconz/qhttprequest_compat.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const QHttpRequestHeader hdr(reinterpret_cast<const char*>(data), size);
    volatile size_t sink = 0;
    sink += hdr.httpMethod();
    sink += hdr.method().size();
    sink += hdr.contentLength();
    sink += hdr.path().size();
    sink += hdr.url().size();
    const size_t n = hdr.pathComponentsCount();
    for (size_t i = 0; i < n; i++)
        sink += hdr.pathAt(i).size();
    static const char *keys[] = { "Content-Type", "Content-Length", "Accept", "Origin", "Host",
                                  "Authorization", "Upgrade", "Access-Control-Request-Method" };
    for (const char *k : keys)
    {
        const QLatin1String key(k);
        if (hdr.hasKey(key))
            sink += hdr.value(key).size();
    }
    sink += hdr.parseStatus();
    QHttpRequestHeader copy(hdr);
    sink += copy.pathComponentsCount();
    return 0;
}
