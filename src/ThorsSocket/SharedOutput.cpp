#include "SharedOutput.h"
#include "ConnectionUtil.h"
#include "ThorsLogging/ThorsLogging.h"

using namespace ThorsAnvil::ThorsSocket;

THORS_SOCKET_HEADER_ONLY_INCLUDE
SharedOutput::SharedOutput(int fd)
    : fd{fd}
    , restoreBlocking{false}
    , owner{noOwner}
{}

THORS_SOCKET_HEADER_ONLY_INCLUDE
SharedOutput::~SharedOutput()
{
    if (restoreBlocking) {
        thorChangeFDNonBlocking(fd, false);
    }
}

THORS_SOCKET_HEADER_ONLY_INCLUDE
void SharedOutput::setNonBlocking()
{
    int state = thorIsFDNonBlocking(fd);
    if (state == 1) {
        return;
    }
    if (state == -1 || thorChangeFDNonBlocking(fd, true) != 0)
    {
        ThorsLogAndThrowDebug(
            std::runtime_error,
            "ThorsAnvil::ThorsSocket::SharedOutput",
            "setNonBlocking",
            " :Failed to set non blocking.",
            " errno = ", errno, " ", getErrNoStrUnix(errno),
            " msg >", getErrMsgUnix(errno), "<"
        );
    }
    restoreBlocking = true;
}

THORS_SOCKET_HEADER_ONLY_INCLUDE
bool SharedOutput::tryAcquire(int id)
{
    int expected = noOwner;
    return owner.compare_exchange_strong(expected, id) || expected == id;
}

THORS_SOCKET_HEADER_ONLY_INCLUDE
void SharedOutput::release(int id)
{
    int expected = id;
    if (owner.compare_exchange_strong(expected, noOwner) && releaseNotify) {
        releaseNotify();
    }
}
