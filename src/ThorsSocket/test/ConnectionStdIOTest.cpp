#include <gtest/gtest.h>
#include "SocketStream.h"
#include "ConnectionUtil.h"

#include <fcntl.h>
#include <unistd.h>
#include <type_traits>

using ThorsAnvil::ThorsSocket::Blocking;
using ThorsAnvil::ThorsSocket::IOData;
using ThorsAnvil::ThorsSocket::MessageInfo;
using ThorsAnvil::ThorsSocket::Mode;
using ThorsAnvil::ThorsSocket::SharedOutput;
using ThorsAnvil::ThorsSocket::Socket;
using ThorsAnvil::ThorsSocket::SocketStream;
using ThorsAnvil::ThorsSocket::StdIOInfo;

#ifndef __WINNT__
// Windows does not support non blocking pipes. See ConnectionUtil.cpp

struct TestPipe
{
    int fd[2];
    TestPipe()                  {if (::pipe(fd) != 0) {throw std::runtime_error("pipe failed");}}
    ~TestPipe()                 {closeRead();closeWrite();}
    void closeRead()            {if (fd[0] != -1) {::close(fd[0]);fd[0] = -1;}}
    void closeWrite()           {if (fd[1] != -1) {::close(fd[1]);fd[1] = -1;}}
    void put(std::string_view data) {ASSERT_EQ(static_cast<ssize_t>(data.size()), ::write(fd[1], data.data(), data.size()));}
    std::string get()
    {
        char buffer[1000];
        ssize_t size = ::read(fd[0], buffer, sizeof(buffer));
        return std::string(buffer, size > 0 ? size : 0);
    }
};

TEST(ConnectionStdIOTest, DefaultIsStdInStdOut)
{
    StdIOInfo   info;
    EXPECT_EQ(0, info.in);
    EXPECT_EQ(1, info.output->getFD());
}

TEST(ConnectionStdIOTest, ReadAndWrite)
{
    TestPipe        in;
    TestPipe        out;
    SocketStream    stream{Socket{StdIOInfo{in.fd[0], std::make_shared<SharedOutput>(out.fd[1])}, Blocking::No}};

    in.put("Line 1\nLine 2");
    in.closeWrite();

    std::string line;
    EXPECT_TRUE(std::getline(stream, line));
    EXPECT_EQ("Line 1", line);
    stream << "Reply\n" << std::flush;
    EXPECT_EQ("Reply\n", out.get());

    EXPECT_TRUE(std::getline(stream, line));
    EXPECT_EQ("Line 2", line);
    EXPECT_FALSE(std::getline(stream, line));
}

TEST(ConnectionStdIOTest, FlagsRestoredAndDescriptorsNotClosed)
{
    TestPipe        in;
    TestPipe        out;
    ASSERT_NE(-1, ::fcntl(out.fd[1], F_SETFL, O_APPEND));
    {
        Socket      socket{StdIOInfo{in.fd[0], std::make_shared<SharedOutput>(out.fd[1])}, Blocking::No};
        EXPECT_EQ(in.fd[0],  socket.socketId(Mode::Read));
        EXPECT_EQ(out.fd[1], socket.socketId(Mode::Write));
        EXPECT_EQ(1, thorIsFDNonBlocking(in.fd[0]));
        EXPECT_EQ(1, thorIsFDNonBlocking(out.fd[1]));
        EXPECT_NE(0, ::fcntl(out.fd[1], F_GETFL) & O_APPEND);
    }
    EXPECT_EQ(0, thorIsFDNonBlocking(in.fd[0]));
    EXPECT_EQ(0, thorIsFDNonBlocking(out.fd[1]));
    EXPECT_NE(0, ::fcntl(out.fd[1], F_GETFL) & O_APPEND);
}

TEST(ConnectionStdIOTest, MessageReadThenEOF)
{
    TestPipe        out;
    std::string     data("The message\n");
    SocketStream    stream{Socket{MessageInfo{std::move(data), std::make_shared<SharedOutput>(out.fd[1]), 100}, Blocking::No}};

    EXPECT_EQ(100, stream.getSocket().socketId());
    std::string line;
    EXPECT_TRUE(std::getline(stream, line));
    EXPECT_EQ("The message", line);
    EXPECT_FALSE(std::getline(stream, line));
}

TEST(ConnectionStdIOTest, MessageIsMovedNotCopied)
{
    static_assert( std::is_constructible_v<MessageInfo, std::string&&,      std::shared_ptr<SharedOutput>, int>);
    static_assert(!std::is_constructible_v<MessageInfo, std::string&,       std::shared_ptr<SharedOutput>, int>);
    static_assert(!std::is_constructible_v<MessageInfo, std::string const&, std::shared_ptr<SharedOutput>, int>);

    TestPipe        out;
    std::string     data(1000, 'X');
    char const*     address = data.data();

    MessageInfo     info{std::move(data), std::make_shared<SharedOutput>(out.fd[1]), 100};
    EXPECT_EQ(address, info.message.data());

    Socket          socket{std::move(info), Blocking::No};
    EXPECT_TRUE(info.message.empty());

    std::string     result(1000, ' ');
    EXPECT_EQ(1000u, socket.getMessageData(result.data(), result.size()).dataSize);
    EXPECT_EQ(std::string(1000, 'X'), result);
}

TEST(ConnectionStdIOTest, OutputOwnedUntilEndOfLine)
{
    TestPipe        out;
    auto            output = std::make_shared<SharedOutput>(out.fd[1]);
    int             released = 0;
    output->setReleaseNotify([&](){++released;});

    Socket          one{MessageInfo{"", output, 1}, Blocking::No};
    Socket          two{MessageInfo{"", output, 2}, Blocking::No};

    EXPECT_EQ(4u, one.tryPutMessageData("Part", 4).dataSize);
    EXPECT_TRUE(output->isOwner(1));

    IOData  blocked = two.tryPutMessageData("Two\n", 4);
    EXPECT_EQ(0u, blocked.dataSize);
    EXPECT_TRUE(blocked.blocked);
    EXPECT_EQ(0, released);

    EXPECT_EQ(5u, one.tryPutMessageData(" End\n", 5).dataSize);
    EXPECT_FALSE(output->isOwner(1));
    EXPECT_EQ(1, released);

    EXPECT_EQ(4u, two.tryPutMessageData("Two\n", 4).dataSize);
    EXPECT_EQ("Part End\nTwo\n", out.get());
}

TEST(ConnectionStdIOTest, OutputReleasedOnClose)
{
    TestPipe        out;
    auto            output = std::make_shared<SharedOutput>(out.fd[1]);
    Socket          one{MessageInfo{"", output, 1}, Blocking::No};

    one.tryPutMessageData("Part", 4);
    EXPECT_FALSE(output->tryAcquire(2));
    one.close();
    EXPECT_TRUE(output->tryAcquire(2));
}

TEST(ConnectionStdIOTest, OwnershipKeptWhenOutputIsFull)
{
    TestPipe        out;
    auto            output = std::make_shared<SharedOutput>(out.fd[1]);
    Socket          one{MessageInfo{"", output, 1}, Blocking::No};
    std::string     big(1'000'000, 'X');

    IOData  result = one.tryPutMessageData(big.data(), big.size());
    EXPECT_TRUE(result.blocked);
    EXPECT_LT(result.dataSize, big.size());
    EXPECT_TRUE(output->isOwner(1));
}
#endif
