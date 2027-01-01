#ifndef THORSANVIL_THORSSOCKET_SHARED_OUTPUT_H
#define THORSANVIL_THORSSOCKET_SHARED_OUTPUT_H

/*
 * An output file descriptor (usually std::cout) that is shared by several connections.
 *
 * Each connection has a unique id and must own the output while it is writing a line.
 * Ownership is held until the line terminator '\n' has been written, so lines written by
 * different connections are never mixed together.
 *
 * Ownership belongs to the id, not to a thread. So a co-routine can yield while it owns the
 * output and be resumed by a different thread. There is deliberately no blocking acquire():
 * if all the threads were blocked here there would be no thread left to resume the owner.
 *
 * The file descriptor is not owned by this object and is never closed.
 */

#include "ThorsSocketConfig.h"

#include <atomic>
#include <functional>

namespace ThorsAnvil::ThorsSocket
{

class SharedOutput
{
    static constexpr int    noOwner = -1;

    int                     fd;
    bool                    restoreBlocking;
    std::atomic<int>        owner;
    std::function<void()>   releaseNotify;

    public:
        explicit SharedOutput(int fd);
        ~SharedOutput();

        SharedOutput(SharedOutput const&)               = delete;
        SharedOutput& operator=(SharedOutput const&)    = delete;

        int  getFD()            const   {return fd;}
        bool isOwner(int id)    const   {return owner == id;}

        // The original mode is restored by the destructor.
        void setNonBlocking();

        // Returns true if 'id' owns the output (including if it already did).
        bool tryAcquire(int id);
        // Does nothing if 'id' is not the owner.
        void release(int id);

        // Called after each release. Not thread safe: set this before sharing the object between threads.
        void setReleaseNotify(std::function<void()>&& notify)   {releaseNotify = std::move(notify);}
};

}

#if THORS_SOCKET_HEADER_ONLY
#include "SharedOutput.source"
#endif

#endif
