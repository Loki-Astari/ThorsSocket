#ifndef THORSANVIL_THORSSOCKET_CONNECTION_STDIO_H
#define THORSANVIL_THORSSOCKET_CONNECTION_STDIO_H

#include "ThorsSocketConfig.h"
#include "ConnectionSocketPipe.h"
#include "SharedOutput.h"

#include <memory>
#include <string>

namespace ThorsAnvil::ThorsSocket::ConnectionType
{

/*
 * Base for connections that write to a SharedOutput.
 * Output must be '\n' terminated, as this is what allows the other connections to write.
 *
 * writeToStream() reports "blocked" in two situations:
 *      Another connection is part way through a line:  SharedOutput::isOwner() is false.
 *      The file descriptor is full:                    SharedOutput::isOwner() is true.
 */
class SharedOutputClient: public ConnectionSocketPipe
{
    std::shared_ptr<SharedOutput>   output;
    int                             id;
    bool                            open;
    public:
        SharedOutputClient(std::shared_ptr<SharedOutput> output, int id, Blocking blocking);
        virtual ~SharedOutputClient();

        virtual bool isConnected()                          const   override    {return open;}
        virtual int  socketId(Mode rw)                      const   override    {return rw == Mode::Read ? id : output->getFD();}
        virtual void close()                                        override;
        virtual void release()                                      override    {close();}

        virtual IOData writeToStream(char const* buffer, std::size_t size)  override;

        virtual int getWriteFD()                            const   override    {return output->getFD();}
};

/* Reads from a file descriptor (usually std::cin). Does not own (or close) the file descriptor. */
class StdIO: public SharedOutputClient
{
    int     in;
    bool    restoreBlocking;
    public:
        StdIO(StdIOInfo const& info, Blocking blocking);
        virtual ~StdIO();

        virtual int getReadFD()                             const   override    {return in;}
        virtual std::string_view protocol()                 const   override    {return "stdio";}
};

/* Reads from a string. */
class Message: public SharedOutputClient
{
    std::string     message;
    std::size_t     position;
    public:
        Message(MessageInfo&& info, Blocking blocking);

        virtual IOData readFromStream(char* buffer, std::size_t size)       override;

        virtual int getReadFD()                             const   override    {return -1;}
        virtual std::string_view protocol()                 const   override    {return "message";}
};

}

#if THORS_SOCKET_HEADER_ONLY
#include "ConnectionStdIO.source"
#endif

#endif
