// Fuzz harness: the XML readers OpenModScan uses for its .omdd window files and saved settings
// (ConnectionDetails, DisplayDefinition, ModbusSimulationParams, PulseParams, ...). Each reader is
// the project's own `QXmlStreamReader >> value` operator, applied wherever its element name occurs.
#include <QByteArray>
#include <QCoreApplication>
#include <QXmlStreamReader>

#include "connectiondetails.h"
#include "displaydefinition.h"
#include "modbussimulationparams.h"
#include "modbuswriteparams.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    static int argc = 1;
    static char name[] = "fuzz_xml_params";
    static char *argv[] = { name, nullptr };
    static QCoreApplication app(argc, argv);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    QXmlStreamReader xml(QByteArray(reinterpret_cast<const char *>(data), int(size)));

    volatile unsigned sink = 0;
    while (!xml.atEnd()) {
        xml.readNext();
        if (!xml.isStartElement()) continue;

        const QString n = xml.name().toString();
        if (n == QLatin1String("ConnectionDetails")) { ConnectionDetails v; xml >> v; sink = sink + unsigned(v.TcpParams.ServicePort); }
        else if (n == QLatin1String("TcpConnectionParams")) { TcpConnectionParams v; xml >> v; sink = sink + unsigned(v.ServicePort); }
        else if (n == QLatin1String("SerialConnectionParams")) { SerialConnectionParams v; xml >> v; sink = sink + unsigned(v.PortName.size()); }
        else if (n == QLatin1String("DisplayDefinition")) { DisplayDefinition v; xml >> v; sink = sink + unsigned(v.Length); }
        else if (n == QLatin1String("ModbusSimulationParams")) { ModbusSimulationParams v; xml >> v; sink = sink + unsigned(int(v.Interval)); }
        else if (n == QLatin1String("PulseParams")) { PulseParams v; xml >> v; sink = sink + unsigned(v.Duration); }
    }
    return 0;
}
