// Fuzz harness: OpenModScan's Modbus frame decoding (ModbusMessage::create), the entry point the
// traffic view uses for RTU and TCP frames read from a device or serial port.
// Byte 0 selects protocol (bit 0) and request/response (bit 1); the rest is the raw frame.
#include <QByteArray>
#include <QCoreApplication>
#include <QDateTime>
#include <QTimeZone>

#include "modbusmessages/modbusmessages.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    static int argc = 1;
    static char name[] = "fuzz_modbusmessage";
    static char *argv[] = { name, nullptr };
    static QCoreApplication app(argc, argv);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return -1;

    const auto protocol = (data[0] & 1) ? ModbusMessage::Tcp : ModbusMessage::Rtu;
    const bool request = (data[0] & 2) != 0;
    const QByteArray frame(reinterpret_cast<const char *>(data + 1), int(size - 1));
    const QDateTime ts = QDateTime::fromSecsSinceEpoch(0, QTimeZone::UTC);

    const auto msg = ModbusMessage::create(frame, protocol, ts, request);
    if (!msg) return 0;

    volatile int sink = 0;
    sink += msg->isValid();
    sink += msg->isException();
    sink += msg->deviceId();
    sink += int(msg->functionCode());
    sink += msg->rawData().size();
    if (msg->isException()) sink += int(msg->exception());
    for (auto mode : { DataDisplayMode::Binary, DataDisplayMode::UInt16, DataDisplayMode::Hex,
                       DataDisplayMode::FloatingPt, DataDisplayMode::Int32 })
        sink += msg->toString(mode).size();

    if (auto m = dynamic_cast<const ReadHoldingRegistersRequest *>(msg.data())) sink += m->startAddress() + m->length();
    if (auto m = dynamic_cast<const WriteMultipleRegistersRequest *>(msg.data())) sink += m->startAddress() + m->byteCount() + m->values().size();
    if (auto m = dynamic_cast<const WriteMultipleCoilsRequest *>(msg.data())) sink += m->startAddress() + m->byteCount() + m->values().size();
    if (auto m = dynamic_cast<const ReadFileRecordResponse *>(msg.data())) sink += m->byteCount() + m->data().size();
    if (auto m = dynamic_cast<const ReadWriteMultipleRegistersRequest *>(msg.data())) sink += m->readStartAddress() + m->writeLength() + m->writeValues().size();
    if (auto m = dynamic_cast<const GetCommEventLogResponse *>(msg.data())) sink += m->byteCount() + m->events().size();
    if (auto m = dynamic_cast<const MaskWriteRegisterRequest *>(msg.data())) sink += m->address() + m->andMask() + m->orMask();

    // The ADU classes directly: checksum and PDU accessors on arbitrary-length frames.
    const QModbusAduRtu rtu(frame);
    sink += rtu.isValid() + rtu.checksum() + rtu.calcChecksum() + rtu.pdu().dataSize();
    const QModbusAduTcp tcp(frame);
    sink += tcp.isValid() + tcp.pdu().dataSize() + tcp.serverAddress();
    return 0;
}
