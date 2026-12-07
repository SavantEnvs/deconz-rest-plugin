// Fuzz the plugin's hand-written JSON parser (json.cpp), which parses every REST API request body
// (rest_*.cpp: Json::parse(req.content, ok)), and round-trip the result through Json::serialize.
#include <stddef.h>
#include <stdint.h>
#include <QString>
#include <QVariant>
#include "json.h"
#include "utils/scratchmem.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    ScratchMemInit(); // done once by the plugin at startup (de_web_plugin.cpp)
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // REST handlers get the body as a QString built from the UTF-8 request content
    const QString str = QString::fromUtf8(reinterpret_cast<const char*>(data), int(size));
    bool ok = false;
    const QVariant v = Json::parse(str, ok);
    if (ok)
    {
        bool ok2 = false;
        const QByteArray out = Json::serialize(v, ok2);
        (void)out;
    }
    return 0;
}
