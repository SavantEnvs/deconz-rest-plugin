// Fuzz the Zigbee ZCL frame decoder the plugin runs on every received APS indication
// (de_web_plugin.cpp: deCONZ::ZclFrame::readFromStream on ind.asdu()), followed by the attribute
// record decode the cluster handlers do for Read Attributes Response / Report Attributes
// (air_quality.cpp, xiaomi.cpp, ...: deCONZ::ZclAttribute::readFromStream on zclFrame.payload()).
// The decoder lives in deconz-lib (zcl.cpp), compiled instrumented from the pinned source.
#include <stddef.h>
#include <stdint.h>
#include <QByteArray>
#include <QDataStream>
#include <QString>
#include "deconz/zcl.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    // The host application creates the ZCL memory pool once at startup; ZclFrame/ZclAttribute
    // allocate their private data from it. It only recycles freed objects, so it carries no
    // input-dependent state between iterations.
    static deCONZ::ZclMemory *zclMemory = new deCONZ::ZclMemory;
    (void)zclMemory;
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const QByteArray asdu(reinterpret_cast<const char*>(data), int(size));
    QDataStream stream(asdu);
    stream.setByteOrder(QDataStream::LittleEndian);

    deCONZ::ZclFrame zclFrame;
    zclFrame.readFromStream(stream);

    volatile unsigned sink = zclFrame.commandId() + zclFrame.sequenceNumber() + zclFrame.manufacturerCode();

    if (!zclFrame.isProfileWideCommand())
        return 0;

    const bool isReadAttr = zclFrame.commandId() == deCONZ::ZclReadAttributesResponseId;
    const bool isReporting = zclFrame.commandId() == deCONZ::ZclReportAttributesId;
    if (!isReadAttr && !isReporting)
        return 0;

    QDataStream ps(zclFrame.payload());
    ps.setByteOrder(QDataStream::LittleEndian);

    while (!ps.atEnd())
    {
        quint16 attrId;
        quint8 attrTypeId;

        ps >> attrId;
        if (isReadAttr)
        {
            quint8 status;
            ps >> status;
            if (status != deCONZ::ZclSuccessStatus)
                continue;
        }
        ps >> attrTypeId;
        if (ps.status() != QDataStream::Ok)
            break;

        deCONZ::ZclAttribute attr(attrId, attrTypeId, QLatin1String(""), deCONZ::ZclRead, false);
        if (!attr.readFromStream(ps))
            continue;

        sink += attr.numericValue().u32;
        sink += attr.toString().size();

        // re-encode the decoded value, as the plugin does when it writes attributes back
        QByteArray out;
        QDataStream os(&out, QIODevice::WriteOnly);
        os.setByteOrder(QDataStream::LittleEndian);
        attr.writeToStream(os);
        sink += out.size();
    }
    return 0;
}
