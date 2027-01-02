#include <gtest/gtest.h>
#include "Server.h"
#include "Socket.h"
#include <thread>
#include "CertInfo.h"
#ifndef __WINNT__
#include <sys/resource.h>
#endif

using ThorsAnvil::ThorsSocket::Server;
using ThorsAnvil::ThorsSocket::SSLctx;
using ThorsAnvil::ThorsSocket::SSLMethodType;
using ThorsAnvil::ThorsSocket::DeferAccept;
using ThorsAnvil::ThorsSocket::ServerInit;
using ThorsAnvil::ThorsSocket::SServerInfo;
using ThorsAnvil::ThorsSocket::Socket;
using ThorsAnvil::ThorsSocket::SocketInfo;
using ThorsAnvil::ThorsSocket::SSocketInfo;
using ThorsAnvil::ThorsSocket::Mode;
using ThorsAnvil::ThorsSocket::Blocking;
using ThorsAnvil::ThorsSocket::ServerInfo;

class SocketSetUp
{
#ifdef  __WINNT__
    public:
        SocketSetUp()
        {
            WSADATA wsaData;
            WORD wVersionRequested = MAKEWORD(2, 2);
            int err = WSAStartup(wVersionRequested, &wsaData);
            if (err != 0) {
                printf("WSAStartup failed with error: %d\n", err);
                throw std::runtime_error("Failed to set up Sockets");
            }
        }
        ~SocketSetUp()
        {
            WSACleanup();
        }
#endif
};



TEST(ServerTest, ServerCreateVeriantSocket)
{
    SocketSetUp     setup;

    int port = 8000;
    Server  server{ServerInit{ServerInfo{port}}, Blocking::Yes};
}

TEST(ServerTest, ServerCreateSocket)
{
    SocketSetUp     setup;

    int port = 8001;
    Server  server{ServerInfo{port}, Blocking::Yes};
}

TEST(ServerTest, ServerCreateSocketImplied)
{
    SocketSetUp     setup;

    int port = 8002;
    Server  server{port, Blocking::Yes};
}

TEST(ServerTest, ServerCreateSocketWithPort)
{
    SocketSetUp     setup;

    int port = 8003;
    Server  server{port, Blocking::Yes};
}

TEST(ServerTest, ServerCreateVeriantSecureSocket)
{
    SocketSetUp     setup;

    int port = 8005;
    SSLctx  ctx{SSLMethodType::Server};
    Server  server{ServerInit{SServerInfo{port, std::move(ctx)}}, Blocking::Yes};
}

TEST(ServerTest, ServerCreateSecureSocket)
{
    SocketSetUp     setup;

    int port = 8005;
    SSLctx  ctx{SSLMethodType::Server};
    Server  server{SServerInfo{port, std::move(ctx)}, Blocking::Yes};
}

TEST(ServerTest, ServerCreateSecureSocketImplied)
{
    SocketSetUp     setup;

    int port = 8006;
    SSLctx  ctx{SSLMethodType::Server};
    Server  server{{port, std::move(ctx)}, Blocking::Yes};
}

TEST(ServerTest, ServerCreateSecureSocketPortCTX)
{
    SocketSetUp     setup;

    int port = 8007;
    SSLctx  ctx{SSLMethodType::Server};
    Server  server{port, std::move(ctx), Blocking::Yes};
}

TEST(ServerTest, serverAcceptConnection)
{
    SocketSetUp     setup;
    int port = 8008;

    std::string     message = "TestMessage";

    std::mutex              mutex;
    std::condition_variable condition;
    bool                    ready = false;

    std::thread  backgound([&]()
    {
        Server  server{ServerInfo{port}, Blocking::Yes};

        {
            std::unique_lock        lock(mutex);
            ready = true;
            condition.notify_one();
        }

        Socket  client = server.accept(Blocking::Yes);

        ASSERT_NE(0, client.socketId(Mode::Read));

        client.putMessageData(message.c_str(), message.size());
    });


    std::unique_lock        lock(mutex);
    condition.wait(lock, [&]{return ready;});

    Socket  socket(SocketInfo{"127.0.0.1", port});
    ASSERT_NE(0, socket.socketId(Mode::Read));

    char    buffer[12] = {0};
    socket.getMessageData(buffer, message.size());
    EXPECT_EQ(message, buffer);

    backgound.join();
}

using ThorsAnvil::ThorsSocket::SSLctx;
using ThorsAnvil::ThorsSocket::CertificateInfo;
using ThorsAnvil::ThorsSocket::CertifcateAuthorityFile;
using ThorsAnvil::ThorsSocket::SSLMethodType;
using ThorsAnvil::ThorsSocket::SServerInfo;


TEST(ServerTest, SecureServerCreate)
{
    SocketSetUp     setup;
    int             port = 8009;
    SSLctx          ctx{SSLMethodType::Server};
    Server          server{SServerInfo{port, std::move(ctx)}};
}

TEST(ServerTest, SecureserverAcceptConnection)
{
#if defined(THOR_DISABLE_TEST_WITH_INTEGRATION) && (THOR_DISABLE_TEST_WITH_INTEGRATION > 0)
    GTEST_SKIP();
#endif
    SocketSetUp     setup;
    int             port = 8010;
    CertificateInfo certificate{SERVER_CERT, SERVER_KEY};

    std::string     message = "Secure TestMessage";

    std::mutex              mutex;
    std::condition_variable condition;
    bool                    ready = false;

    std::thread  backgound([&]()
    {
        SSLctx          ctx{SSLMethodType::Server, certificate};
        Server  server{SServerInfo{port, std::move(ctx)}};

        {
            std::unique_lock        lock(mutex);
            ready = true;
            condition.notify_one();
        }

        Socket  client = server.accept(Blocking::Yes);

        ASSERT_NE(0, client.socketId(Mode::Read));

        client.putMessageData(message.c_str(), message.size());
    });


    std::unique_lock        lock(mutex);
    condition.wait(lock, [&]{return ready;});

    CertificateInfo certificateClient{CLIENT_CERT, CLIENT_KEY};
    SSLctx          ctxClient{SSLMethodType::Client, certificateClient, CertifcateAuthorityFile{ROOT_CA}};
    Socket  socket(SSocketInfo{"127.0.0.1", port, ctxClient, DeferAccept::No});
    ASSERT_NE(0, socket.socketId(Mode::Read));

    char    buffer[50] = {0};
    socket.getMessageData(buffer, message.size());
    socket.close();
    EXPECT_EQ(message, buffer);

    backgound.join();
}

TEST(ServerTest, SecureserverAcceptConnectionNoPassword)
{
#if defined(THOR_DISABLE_TEST_WITH_INTEGRATION) && (THOR_DISABLE_TEST_WITH_INTEGRATION > 0)
    GTEST_SKIP();
#endif
    SocketSetUp     setup;
    int             port = 8011;
    CertificateInfo certificate{SERVER_CERT, SERVER_KEY};

    std::string     message = "Secure TestMessage";

    std::mutex              mutex;
    std::condition_variable condition;
    bool                    ready = false;

    std::thread  backgound([&]()
    {
        SSLctx          ctx{SSLMethodType::Server,
                            CertificateInfo{SERVER_CERT, SERVER_KEY}
                           };
        Server  server{SServerInfo{port, std::move(ctx)}, Blocking::Yes};

        {
            std::unique_lock        lock(mutex);
            ready = true;
            condition.notify_one();
        }

        Socket  client = server.accept(Blocking::Yes);

        ASSERT_NE(0, client.socketId(Mode::Read));

        client.putMessageData(message.c_str(), message.size());
    });


    std::unique_lock        lock(mutex);
    condition.wait(lock, [&]{return ready;});

    CertificateInfo certificateClient{CLIENT_CERT, CLIENT_KEY};
    SSLctx          ctxClient{SSLMethodType::Client, certificateClient, CertifcateAuthorityFile{ROOT_CA}};
    Socket  socket(SSocketInfo{"127.0.0.1", port, ctxClient, DeferAccept::No});
    ASSERT_NE(0, socket.socketId(Mode::Read));

    char    buffer[50] = {0};
    socket.getMessageData(buffer, message.size());
    socket.close();
    EXPECT_EQ(message, buffer);

    backgound.join();
}

#ifndef __WINNT__
// While this object is alive the process can not open any more file descriptors.
// Those that are already open can still be used.
class NoFileDescriptors
{
    rlimit  original;
    public:
        NoFileDescriptors()
        {
            ::getrlimit(RLIMIT_NOFILE, &original);
            rlimit  none = original;
            none.rlim_cur = 3;
            ::setrlimit(RLIMIT_NOFILE, &none);
        }
        ~NoFileDescriptors()
        {
            ::setrlimit(RLIMIT_NOFILE, &original);
        }
        NoFileDescriptors(NoFileDescriptors const&)             = delete;
        NoFileDescriptors& operator=(NoFileDescriptors const&)  = delete;
};

void checkAcceptRecovers(Server& server, int port)
{
    // The connection is made by the OS. It does not need the server to call accept().
    Socket      socket{SocketInfo{"127.0.0.1", port}};
    {
        NoFileDescriptors   noFileDescriptors;
        Socket  client = server.accept(Blocking::Yes, DeferAccept::Yes);
        EXPECT_FALSE(client.isConnected());
    }
    // Depending on the OS the first client may have been dropped.
    Socket      another{SocketInfo{"127.0.0.1", port}};
    Socket      client = server.accept(Blocking::Yes, DeferAccept::Yes);
    EXPECT_TRUE(client.isConnected());
}

TEST(ServerTest, AcceptWithNoFileDescriptors)
{
    int         port = 8012;
    Server      server{ServerInfo{port}, Blocking::Yes};
    checkAcceptRecovers(server, port);
}

TEST(ServerTest, SecureAcceptWithNoFileDescriptors)
{
    int         port = 8013;
    SSLctx      ctx{SSLMethodType::Server};
    Server      server{SServerInfo{port, std::move(ctx)}, Blocking::Yes};
    checkAcceptRecovers(server, port);
}
#endif
