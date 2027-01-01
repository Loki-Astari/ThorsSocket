#include "ConnectionStdIO.h"
#include "ConnectionUtil.h"
#include "ThorsLogging/ThorsLogging.h"

#include <algorithm>

using namespace ThorsAnvil::ThorsSocket::ConnectionType;
using ThorsAnvil::ThorsSocket::IOData;

THORS_SOCKET_HEADER_ONLY_INCLUDE
SharedOutputClient::SharedOutputClient(std::shared_ptr<SharedOutput> sharedOutput, int id, Blocking blocking)
    : output{std::move(sharedOutput)}
    , id{id}
    , open{true}
{
    if (!output) {
        ThorsLogAndThrowDebug(std::runtime_error, "ThorsAnvil::ThorsSocket::ConnectionType::SharedOutputClient", "SharedOutputClient", "No output provided");
    }
    if (blocking == Blocking::No) {
        output->setNonBlocking();
    }
}

THORS_SOCKET_HEADER_ONLY_INCLUDE
SharedOutputClient::~SharedOutputClient()
{
    output->release(id);
}

THORS_SOCKET_HEADER_ONLY_INCLUDE
void SharedOutputClient::close()
{
    open = false;
    output->release(id);
}

THORS_SOCKET_HEADER_ONLY_INCLUDE
IOData SharedOutputClient::writeToStream(char const* buffer, std::size_t size)
{
    if (!output->tryAcquire(id)) {
        return {0, true, true};
    }

    // Write at most one line so other connections get a chance to write between lines.
    char const* end         = buffer + size;
    char const* newLine     = std::find(buffer, end, '\n');
    bool        hasNewLine  = newLine != end;
    std::size_t lineSize    = (newLine - buffer) + (hasNewLine ? 1 : 0);

    try
    {
        IOData result = ConnectionSocketPipe::writeToStream(buffer, lineSize);
        if (!result.stillOpen || (hasNewLine && result.dataSize == lineSize)) {
            output->release(id);
        }
        return result;
    }
    catch (...)
    {
        output->release(id);
        throw;
    }
}

THORS_SOCKET_HEADER_ONLY_INCLUDE
StdIO::StdIO(StdIOInfo const& info, Blocking blocking)
    : SharedOutputClient{info.output, info.in, blocking}
    , in{info.in}
    , restoreBlocking{false}
{
    if (blocking == Blocking::No && thorIsFDNonBlocking(in) != 1)
    {
        if (thorChangeFDNonBlocking(in, true) != 0)
        {
            ThorsLogAndThrowDebug(
                std::runtime_error,
                "ThorsAnvil::ThorsSocket::ConnectionType::StdIO",
                "StdIO",
                " :Failed to set non blocking.",
                " errno = ", errno, " ", getErrNoStrUnix(errno),
                " msg >", getErrMsgUnix(errno), "<"
            );
        }
        restoreBlocking = true;
    }
}

THORS_SOCKET_HEADER_ONLY_INCLUDE
StdIO::~StdIO()
{
    if (restoreBlocking) {
        thorChangeFDNonBlocking(in, false);
    }
}

THORS_SOCKET_HEADER_ONLY_INCLUDE
Message::Message(MessageInfo&& info, Blocking blocking)
    : SharedOutputClient{std::move(info.output), info.id, blocking}
    , message{std::move(info.message)}
    , position{0}
{}

THORS_SOCKET_HEADER_ONLY_INCLUDE
IOData Message::readFromStream(char* buffer, std::size_t size)
{
    std::size_t count = std::min(size, message.size() - position);
    std::copy_n(message.data() + position, count, buffer);
    position += count;
    return {count, count != 0, false};
}
