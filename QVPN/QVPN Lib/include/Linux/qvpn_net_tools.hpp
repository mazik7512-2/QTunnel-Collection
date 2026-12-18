#pragma once

#include <qvpn_lib.hpp>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <variant>
#include <type_traits>
#include <string.h>
#include <utility>
#include <qvpn_socket_filters.hpp>
#include <linux/bpf.h>
#include <bpf/libbpf.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <netinet/tcp.h>
#include <qvpn_net_rules.hpp>

using SOCKET = long int;


namespace std
{
	/*
	// for socket family class
	template<>
	struct hash<QVPN::Core::NetProtocol> {
		size_t operator()(const QVPN::Core::NetProtocol& data) const {
			return hash<int>()(data);
		}

	};
	*/
}

namespace QVPN {

	namespace NetTools {

		using UByte = QVPN::Core::BaseTypes::UByte;
		using UShort = QVPN::Core::BaseTypes::UShort;
		using UInt = QVPN::Core::BaseTypes::UInt;
		using ULong = QVPN::Core::BaseTypes::ULong;
		using QVPNSocketData = QVPN::Core::QVPNSocketData;


		class LinuxStaticEvents
		{
			using LoadResult = QVPN::Core::LoadResult;

		public:

			static const LoadResult load_bpf_programm_to_mem(std::string_view bpf_prog = "filter.bpf.o");

		};


		const auto bpf_prog_mem = NetTools::LinuxStaticEvents::load_bpf_programm_to_mem();


		class QVPN_Socket;
		class QVPN_RawSocket;


		class eBPFEngine
		{
		private:

			bpf_object* obj_ = nullptr;
			bpf_program* prog_ = nullptr;
			bpf_map* filter_map_ = nullptr;
			int prog_fd_ = -1;
			int filter_map_fd_ = -1;

		public:

			eBPFEngine() = default;

			eBPFEngine(const eBPFEngine& other);
			eBPFEngine(eBPFEngine&& other) noexcept;

			eBPFEngine& operator=(const eBPFEngine& other);
			eBPFEngine& operator=(eBPFEngine&& other) noexcept;

			bool init();
			bool set_filter(QVPN_SocketFilter& f, QVPN_RawSocket& raw_socket);
			bool delete_filter(QVPN_RawSocket& raw_socket);
			bool close();

		};

		enum QVPN_SocketFlags : int
		{
			SF_MSG_DONTWAIT = MSG_DONTWAIT,
			SF_MSG_WAITFORONE = MSG_WAITFORONE,
			SF_MSG_WAITALL = MSG_WAITALL,

			SF_MSG_NOSIGNAL = MSG_NOSIGNAL
		};


		enum QVPN_SocketCodes : int
		{
			SC_CONN_RESET = ECONNRESET,
			SC_BROKEN_SOCKET = EPIPE,
		};


		class QVPNMetaSocketData
		{
			std::unordered_map<QVPN::Core::NetProtocol, int> families_ = { {QVPN::Core::NetProtocol::IPv4, AF_INET}, {QVPN::Core::NetProtocol::IPv6, AF_INET6} };
			std::unordered_map<QVPN::Core::TransportProtocol, int> raw_types_ = { {QVPN::Core::TransportProtocol::TCP, SOCK_RAW}, {QVPN::Core::TransportProtocol::UDP, SOCK_RAW} };
			std::unordered_map<QVPN::Core::TransportProtocol, int> types_ = { {QVPN::Core::TransportProtocol::TCP, SOCK_STREAM }, {QVPN::Core::TransportProtocol::UDP, SOCK_DGRAM } };
			std::unordered_map<QVPN::Core::TransportProtocol, int> protos_ = { {QVPN::Core::TransportProtocol::TCP, IPPROTO_TCP}, {QVPN::Core::TransportProtocol::UDP, IPPROTO_UDP } };
			std::unordered_map<QVPN::Core::TransportProtocol, int> raw_protos_ = { {QVPN::Core::TransportProtocol::TCP, IPPROTO_TCP}, {QVPN::Core::TransportProtocol::UDP, IPPROTO_UDP } };
		public:

			using SockParam = int;

			SockParam get_socket_family(QVPN::Core::NetProtocol net_proto);
			SockParam get_socket_type(QVPN::Core::TransportProtocol t_proto);
			SockParam get_socket_proto(QVPN::Core::TransportProtocol t_proto);

			SockParam get_raw_socket_type(QVPN::Core::TransportProtocol t_proto);
			SockParam get_raw_socket_proto(QVPN::Core::TransportProtocol t_proto);

		};

		class QVPNNetTools
		{
		public:

			using SocketFlags = QVPN_SocketFlags;
			using SocketReturnCodes = QVPN_SocketCodes;

			using Socket = QVPN_Socket;
			using RawSocket = QVPN_RawSocket;
			using SocketFilter = QVPN_SocketFilter;
			using NetRule = RawSocketStabilityRule<QVPN::Core::TransportProtocol::TCP>;
			using FilterEngine = eBPFEngine;

			static Socket create_socket(QVPN::Core::NetProtocol net_proto, QVPN::Core::TransportProtocol t_proto);
			static RawSocket create_raw_socket(QVPN::Core::NetProtocol net_proto, QVPN::Core::TransportProtocol t_proto);

			static Socket create_socket_by_connection(NetProtocol net_proto, TransportProtocol t_proto, const QVPNSocketData& connection_data, UInt local_isn, UInt remote_isn);

			static eBPFEngine create_filter_engine();

			static SocketFilter create_socket_filter(const QVPN::Core::QVPNSocketData& s_data);
			static SocketFilter create_socket_filter(const QVPN::Core::QVPNServerSocketData& s_data);

			static NetRule create_net_rule();

			static UShort hton(UShort num);
			static UShort ntoh(UShort num);

			static UInt hton(UInt num);
			static UInt ntoh(UInt num);

			static ULong hton(ULong num);
			static ULong ntoh(ULong num);

		};

		namespace details
		{
			// inline - no odr usage
			inline QVPN::Core::NetData qvpn_connect_(SOCKET& socket, const QVPN::Core::IPv4Address& addr, const UShort port)
			{
				struct sockaddr_in serverAddr {};
				memset(&serverAddr, 0, sizeof(serverAddr));
				int addr_len = sizeof(serverAddr);
				serverAddr.sin_family = AF_INET;
				serverAddr.sin_port = htons(port);
				serverAddr.sin_addr.s_addr = htonl(addr.to_uint());//std::visit([](const auto& address) { return address.to_uint(); }, addr);

				int res = connect(socket, (sockaddr*)&serverAddr, addr_len);
				int err = 0;
				if (res == -1)
					err = errno;

				sockaddr_in localAddr{};
				socklen_t localAddrLen = sizeof(localAddr);

				getsockname(socket, (sockaddr*)&localAddr, &localAddrLen);

				QVPN::Core::NetAddr net_addr((UByte*)&localAddr.sin_addr.s_addr, (UByte*)&localAddr.sin_addr.s_addr + addr.get_addr_size());

				bool s = (res == 0) ? true : false;
				
					
				return QVPN::Core::NetData{ s , err, net_addr, ntohs(localAddr.sin_port) };
			}

			inline QVPN::Core::NetData qvpn_connect_(SOCKET& socket, const QVPN::Core::IPv6Address& addr, const UShort port)
			{
				struct sockaddr_in6 serverAddr {};
				memset(&serverAddr, 0, sizeof(serverAddr));
				int addr_len = sizeof(serverAddr);
				serverAddr.sin6_family = AF_INET6;
				serverAddr.sin6_port = htons(port);
				//serverAddr.sin6_addr.u.Byte = addr.to_bytes();//std::visit([](const auto& address) { return address.to_bytes(); }, addr);
				auto bytes = addr.to_bytes();
				memcpy(&serverAddr.sin6_addr.__in6_u.__u6_addr8, bytes.data(), bytes.size());
				int res = connect(socket, (sockaddr*)&serverAddr, sizeof(serverAddr));

				sockaddr_in6 localAddr{};
				socklen_t localAddrLen = sizeof(localAddr);

				getsockname(socket, (sockaddr*)&localAddr, &localAddrLen);

				QVPN::Core::NetAddr net_addr((UByte*)&localAddr.sin6_addr.__in6_u.__u6_addr8, (UByte*)&localAddr.sin6_addr.__in6_u.__u6_addr8 + addr.get_addr_size());

				bool s = (res == 0) ? true : false;
				int err = 0;
				if (res == -1)
					err = errno;
				return QVPN::Core::NetData{ s , err, net_addr, port };
			}


			inline QVPN::Core::NetData qvpn_connect_(SOCKET& socket, const QVPN::Core::NetAddr& addr, const UShort port)
			{
				auto addr_family = addr.get_addr_family();
				switch (addr_family)
				{
				case QVPN::Core::NetProtocol::IPv4:
					return qvpn_connect_(socket, addr.to_ipv4(), port);
				case QVPN::Core::NetProtocol::IPv6:
					return qvpn_connect_(socket, addr.to_ipv6(), port);
				default:
					return QVPN::Core::NetData{ false, 0 };
				}
				
			}


			inline QVPN::Core::NetData qvpn_bind_(SOCKET& socket, const QVPN::Core::IPv4Address& addr, const UShort port)
			{
				int err = 0;
				struct sockaddr_in serverAddr {};
				socklen_t addr_len = 4;
				serverAddr.sin_family = AF_INET;
				serverAddr.sin_port = htons(port);
				serverAddr.sin_addr.s_addr = htonl(addr.to_uint());
				int res = bind(socket, (sockaddr*)&serverAddr, sizeof(serverAddr));
				if (res == -1)
					err = errno;
				getsockname(socket, (sockaddr*)&serverAddr, &addr_len);
				QVPN::Core::NetAddr net_addr((UByte*)&serverAddr.sin_addr.s_addr, (UByte*)&serverAddr.sin_addr.s_addr + addr.get_addr_size());

				bool s = (res == 0) ? true : false;
				return QVPN::Core::NetData{ s , err, net_addr, port };
			}

			inline QVPN::Core::NetData qvpn_bind_(SOCKET& socket, const QVPN::Core::IPv6Address& addr, const UShort port)
			{
				int err = 0;
				struct sockaddr_in6 serverAddr {};
				socklen_t addr_len = sizeof(serverAddr);
				serverAddr.sin6_family = AF_INET6;
				serverAddr.sin6_port = htons(port);
				auto bytes = addr.to_bytes();
				memcpy(&serverAddr.sin6_addr.__in6_u.__u6_addr8, bytes.data(), bytes.size());
				int res = bind(socket, (sockaddr*)&serverAddr, sizeof(serverAddr));
				if (res == -1)
					err = errno;
				getsockname(socket, (sockaddr*)&serverAddr, &addr_len);
				QVPN::Core::NetAddr net_addr((UByte*)&serverAddr.sin6_addr.__in6_u.__u6_addr8, (UByte*)&serverAddr.sin6_addr.__in6_u.__u6_addr8 + addr.get_addr_size());

				bool s = (res == 0) ? true : false;
				return QVPN::Core::NetData{ s , err, net_addr, port };
			}

			inline QVPN::Core::NetData qvpn_bind_(SOCKET& socket, const QVPN::Core::NetAddr& addr, const UShort port)
			{
				auto addr_family = addr.get_addr_family();
				switch (addr_family)
				{
				case QVPN::Core::NetProtocol::IPv4:
					return qvpn_bind_(socket, addr.to_ipv4(), port);
				case QVPN::Core::NetProtocol::IPv6:
					return qvpn_bind_(socket, addr.to_ipv6(), port);
				default:
					return QVPN::Core::NetData{ false, -1, NetAddr{}, 0 };
				}
			}

		}


		namespace details
		{
			
			using TransportProtocol = QVPN::Core::TransportProtocol;
			using NetProtocol = QVPN::Core::NetProtocol;

			
			template <QVPN::Core::NetProtocol NetP, QVPN::Core::is_addr Addr, class Socket>
				requires QVPN::Core::is_socket<Socket, Addr> || QVPN::Core::is_raw_socket<Socket, Addr, typename Socket::SocketFilter>
			struct SocketAccept
			{
				Socket operator()(SOCKET& socket, NetProtocol net_proto, TransportProtocol t_proto)
				{
					return Socket{};
				}
			};


			template <class Socket>
				requires QVPN::Core::is_socket<Socket, QVPN::Core::NetAddr> || QVPN::Core::is_raw_socket<Socket, QVPN::Core::NetAddr, typename Socket::SocketFilter>
			struct SocketAccept<NetProtocol::IPv4, QVPN::Core::NetAddr, Socket>
			{
				Socket operator()(SOCKET& socket, NetProtocol net_proto, TransportProtocol t_proto)
				{
					sockaddr_in sock_addr{};
					socklen_t addr_len = sizeof(sock_addr);

					struct sockaddr_in clientAddr {};
					socklen_t clientAddrLen = sizeof(clientAddr);
					auto sock = ::accept(socket, (sockaddr*)&clientAddr, &clientAddrLen);

					getsockname(sock, (sockaddr*)&sock_addr, &addr_len);
					getpeername(sock, (sockaddr*)&clientAddr, &clientAddrLen);

					QVPN::Core::NetAddr net_addr((UByte*)&sock_addr.sin_addr.s_addr, (UByte*)&sock_addr.sin_addr.s_addr + 4);

					QVPN::Core::NetAddr addr((UByte*)&clientAddr.sin_addr.s_addr, (UByte*)&clientAddr.sin_addr.s_addr + 4);
					UShort port = clientAddr.sin_port;
					return Socket(sock, addr, port, net_addr, ntohs(sock_addr.sin_port), t_proto);
				}
			};


			template <class Socket>
			requires QVPN::Core::is_socket<Socket, QVPN::Core::NetAddr> || QVPN::Core::is_raw_socket<Socket, QVPN::Core::NetAddr, typename Socket::SocketFilter>
			struct SocketAccept<NetProtocol::IPv6, QVPN::Core::NetAddr, Socket>
			{
				Socket operator()(SOCKET& socket, NetProtocol net_proto, TransportProtocol t_proto)
				{
					sockaddr_in6 sock_addr{};
					socklen_t addr_len = sizeof(sock_addr);

					struct sockaddr_in6 clientAddr {};
					socklen_t clientAddrLen = sizeof(clientAddr);
					auto sock = ::accept(socket, (sockaddr*)&clientAddr, &clientAddrLen);

					getsockname(sock, (sockaddr*)&sock_addr, &addr_len);
					getpeername(sock, (sockaddr*)&clientAddr, &clientAddrLen);

					QVPN::Core::NetAddr net_addr((UByte*)&sock_addr.sin6_addr.__in6_u.__u6_addr8, (UByte*)&sock_addr.sin6_addr.__in6_u.__u6_addr8 + 16);

					QVPN::Core::NetAddr addr((UByte*)&clientAddr.sin6_addr.__in6_u.__u6_addr8, (UByte*)&clientAddr.sin6_addr.__in6_u.__u6_addr8 + 16);
					UShort port = clientAddr.sin6_port;
					return Socket(sock, addr, port, net_addr, ntohs(sock_addr.sin6_port), t_proto);
				}
			};

			// ƒолжно уместить все (и ipv4, и ipv6)
			template <class Socket>
			requires QVPN::Core::is_socket<Socket, QVPN::Core::NetAddr> || QVPN::Core::is_raw_socket<Socket, QVPN::Core::NetAddr, typename Socket::SocketFilter>
			struct SocketAccept<NetProtocol::NET_UNDEFINED, QVPN::Core::NetAddr, Socket>
			{
				Socket operator()(SOCKET& socket, NetProtocol net_proto, TransportProtocol t_proto)
				{
					switch (net_proto)
					{
					case NetProtocol::IPv4:
						return SocketAccept<NetProtocol::IPv4, QVPN::Core::NetAddr, Socket>{}(socket, net_proto, t_proto);
					case NetProtocol::IPv6:
						return SocketAccept<NetProtocol::IPv6, QVPN::Core::NetAddr, Socket>{}(socket, net_proto, t_proto);
					default:
						break;
					}
					return Socket();
				}
			};



			// Send to
			template <NetProtocol Net, QVPN::Core::is_addr Addr, class Socket>
				requires QVPN::Core::is_socket<Socket, Addr> || QVPN::Core::is_raw_socket<Socket, Addr, typename Socket::SocketFilter>
			struct SocketSendTo
			{
				template <std::random_access_iterator Iter>
				QVPN::Core::NetStatus operator()(SOCKET& socket, NetProtocol net_proto, const Addr& addr, const UShort port, Iter begin, Iter end, int flags)
				{
					return QVPN::Core::NetStatus{};
				}
			};

			template <class Socket>
				requires QVPN::Core::is_socket<Socket, QVPN::Core::NetAddr> || QVPN::Core::is_raw_socket<Socket, QVPN::Core::NetAddr, typename Socket::SocketFilter>
			struct SocketSendTo<NetProtocol::IPv4, QVPN::Core::NetAddr, Socket>
			{
				template <std::random_access_iterator Iter>
				QVPN::Core::NetStatus operator()(SOCKET& socket, NetProtocol net_proto, const QVPN::Core::NetAddr& addr, const UShort port, Iter begin, Iter end, int flags)
				{
					bool s = true;
					sockaddr_in sock_addr{};
					sock_addr.sin_family = AF_INET;
					sock_addr.sin_addr.s_addr = htonl(addr.to_uint());
					sock_addr.sin_port = htons(port);
					socklen_t addr_len = sizeof(sock_addr);
					int err = 0;
					auto size = std::distance(begin, end);
					auto sock = ::sendto(socket, reinterpret_cast<const char*>(begin), size, flags, (sockaddr*)&sock_addr, addr_len);
					if (sock <= 0)
					{
						err = errno;
						s = false;
					}
					return QVPN::Core::NetStatus{ s, err };
				}
			};

			template <class Socket>
				requires QVPN::Core::is_socket<Socket, QVPN::Core::NetAddr> || QVPN::Core::is_raw_socket<Socket, QVPN::Core::NetAddr, typename Socket::SocketFilter>
			struct SocketSendTo<NetProtocol::IPv6, QVPN::Core::NetAddr, Socket>
			{
				template <std::random_access_iterator Iter>
				QVPN::Core::NetStatus operator()(SOCKET& socket, NetProtocol net_proto, const QVPN::Core::NetAddr& addr, const UShort port, Iter begin, Iter end, int flags)
				{
					bool s = true;
					sockaddr_in6 sock_addr{};
					auto addr_bytes = addr.to_bytes();
					memcpy(sock_addr.sin6_addr.__in6_u.__u6_addr8, addr_bytes.data(), addr_bytes.size());
					sock_addr.sin6_family = AF_INET6;
					sock_addr.sin6_port = htons(port);
					socklen_t addr_len = sizeof(sock_addr);
					int err = 0;
					auto size = std::distance(begin, end);
					auto sock = ::sendto(socket, reinterpret_cast<const char*>(begin), size, flags, (sockaddr*)&sock_addr, addr_len);
					if (sock <= 0)
					{
						err = errno;
						s = false;
					}
					return QVPN::Core::NetStatus{ s, err };
				}
			};

			// ƒолжно уместить все (и ipv4, и ipv6)
			template <class Socket>
				requires QVPN::Core::is_socket<Socket, QVPN::Core::NetAddr> || QVPN::Core::is_raw_socket<Socket, QVPN::Core::NetAddr, typename Socket::SocketFilter>
			struct SocketSendTo<NetProtocol::NET_UNDEFINED, QVPN::Core::NetAddr, Socket>
			{
				template <std::random_access_iterator Iter>
				QVPN::Core::NetStatus operator()(SOCKET& socket, NetProtocol net_proto, const QVPN::Core::NetAddr& addr, const UShort port, Iter begin, Iter end, int flags)
				{
					switch (net_proto)
					{
					case NetProtocol::IPv4:
						return SocketSendTo<NetProtocol::IPv4, QVPN::Core::NetAddr, Socket>{}(socket, net_proto, addr, port, begin, end, flags);
					case NetProtocol::IPv6:
						return SocketSendTo<NetProtocol::IPv6, QVPN::Core::NetAddr, Socket>{}(socket, net_proto, addr, port, begin, end, flags);
					default:
						break;
					}
					return QVPN::Core::NetStatus{};
				}
			};


			// Recv from
			template <NetProtocol Net, QVPN::Core::is_addr Addr, class Socket>
				requires QVPN::Core::is_socket<Socket, Addr> || QVPN::Core::is_raw_socket<Socket, Addr, typename Socket::SocketFilter>
			struct SocketRecvFrom
			{
				QVPN::Core::ReceiveDataWInfo<Addr> operator()(SOCKET& socket, NetProtocol net_proto, int flags)
				{
					return QVPN::Core::ReceiveDataWInfo<Addr>{};
				}
			};

			template <class Socket>
				requires QVPN::Core::is_socket<Socket, QVPN::Core::NetAddr> || QVPN::Core::is_raw_socket<Socket, QVPN::Core::NetAddr, typename Socket::SocketFilter>
			struct SocketRecvFrom<NetProtocol::IPv4, QVPN::Core::NetAddr, Socket>
			{
				QVPN::Core::ReceiveDataWInfo<NetAddr> operator()(SOCKET& socket, NetProtocol net_proto, int flags)
				{
					bool s = true;
					std::array<UByte, QVPN::Core::ReceiveDataWInfo<NetAddr>::buffer_size> data{};
					sockaddr_in sock_addr{};
					// sock_addr - out param
					socklen_t addr_len = sizeof(sock_addr);
					int err = 0;
					auto sock = ::recvfrom(socket, reinterpret_cast<char*>(data.data()), data.size(), flags, (sockaddr*)&sock_addr, &addr_len);
					if (sock <= 0)
					{
						err = errno;
						s = false;
					}
					QVPN::Core::NetStatus status{ s, err };
					return QVPN::Core::ReceiveDataWInfo{ status, sock, std::move(data), NetAddr(sock_addr.sin_addr.s_addr), sock_addr.sin_port };
				}
			};

			template <class Socket>
				requires QVPN::Core::is_socket<Socket, QVPN::Core::NetAddr> || QVPN::Core::is_raw_socket<Socket, QVPN::Core::NetAddr, typename Socket::SocketFilter>
			struct SocketRecvFrom<NetProtocol::IPv6, QVPN::Core::NetAddr, Socket>
			{
				QVPN::Core::ReceiveDataWInfo<NetAddr> operator()(SOCKET& socket, NetProtocol net_proto, int flags)
				{
					bool s = true;
					std::array<UByte, QVPN::Core::ReceiveDataWInfo<NetAddr>::buffer_size> data{};
					sockaddr_in6 sock_addr{};
					// sock_addr - out param
					socklen_t addr_len = sizeof(sock_addr);
					int err = 0;
					auto sock = ::recvfrom(socket, reinterpret_cast<char*>(data.data()), data.size(), flags, (sockaddr*)&sock_addr, &addr_len);
					if (sock <= 0)
					{
						err = errno;
						s = false;
					}
					QVPN::Core::NetStatus status{s, err };
					return QVPN::Core::ReceiveDataWInfo{ status, sock, std::move(data), NetAddr{sock_addr.sin6_addr.__in6_u.__u6_addr8, sock_addr.sin6_addr.__in6_u.__u6_addr8 + addr_len}, sock_addr.sin6_port };
				}
			};

			// ƒолжно уместить все (и ipv4, и ipv6)
			template <class Socket>
				requires QVPN::Core::is_socket<Socket, QVPN::Core::NetAddr> || QVPN::Core::is_raw_socket<Socket, QVPN::Core::NetAddr, typename Socket::SocketFilter>
			struct SocketRecvFrom<NetProtocol::NET_UNDEFINED, QVPN::Core::NetAddr, Socket>
			{
				QVPN::Core::ReceiveDataWInfo<NetAddr> operator()(SOCKET& socket, NetProtocol net_proto)
				{
					switch (net_proto)
					{
					case NetProtocol::IPv4:
						return SocketRecvFrom<NetProtocol::IPv4, QVPN::Core::NetAddr, Socket>{}(socket, net_proto);
					case NetProtocol::IPv6:
						return SocketRecvFrom<NetProtocol::IPv6, QVPN::Core::NetAddr, Socket>{}(socket, net_proto);
					default:
						break;
					}
					return QVPN::Core::ReceiveDataWInfo<NetAddr>{};
				}
			};


			struct BPFSocketFilterData
			{
				int prog_fd = -1;
				bpf_object* obj = nullptr;
			};

			static void socket_filter_close_wrapper(bpf_object* obj)
			{
				bpf_object__close(obj);
			}


			template <TransportProtocol Proto>
			class SocketAppendToConnection
			{
			public:
				QVPN::Core::SocketRepairStatus operator()(SOCKET& sock, const QVPNSocketData& connection_data)
				{
					return QVPN::Core::SocketRepairStatus{ false, -1, "Not supported for this proto"};
				}
			};

			template<>
			class SocketAppendToConnection<TransportProtocol::TCP>
			{
			public:

				// isn`s must be in network order
				QVPN::Core::SocketRepairStatus operator()(SOCKET& sock, const QVPNSocketData& connection_data, UInt local_isn, UInt remote_isn)
				{
					using QVPN::Core::SocketRepairStatus;
					// set repair mode on
					int repair = 1;
					//printf("Set repair mode on\n");
					if (setsockopt(sock, SOL_TCP, TCP_REPAIR, &repair, sizeof(repair)) < 0)
						return SocketRepairStatus{ false, errno, strerror(errno) };

					//
					int queue = TCP_SEND_QUEUE;
					//printf("Set send queue\n");
					if (setsockopt(sock, SOL_TCP, TCP_REPAIR_QUEUE, &queue, sizeof(queue)) < 0)
						return SocketRepairStatus{ false, errno, strerror(errno) };

					// set start seq
					//printf("Set client seq\n");
					UInt seq = local_isn + 1;
					if (setsockopt(sock, SOL_TCP, TCP_QUEUE_SEQ, &seq, sizeof(seq)) < 0)
						return SocketRepairStatus{ false, errno, strerror(errno) };

					// set server seq 
					queue = TCP_RECV_QUEUE;
					//printf("Set server seq\n");
					if (setsockopt(sock, SOL_TCP, TCP_REPAIR_QUEUE, &queue, sizeof(queue)) < 0)
						return SocketRepairStatus{ false, errno, strerror(errno) };

					// set rcv next
					uint32_t rcv_nxt = remote_isn + 1;
					//printf("Set rcv next\n");
					if (setsockopt(sock, SOL_TCP, TCP_QUEUE_SEQ, &rcv_nxt, sizeof(rcv_nxt)) < 0)
						return SocketRepairStatus{ false, errno, strerror(errno) };

					// bind to local addr
					//printf("trying bind to %s:%d\n", connection_data.local_addr.to_string().c_str(), connection_data.local_port);
					auto bind_res = details::qvpn_bind_(sock, connection_data.local_addr, connection_data.local_port);
					//printf("Bind to local addr\n");
					if (!bind_res.success)
						return SocketRepairStatus{ false, bind_res.status, strerror(bind_res.status) };

					// connect (in repair mode, doesnt install connection, just write in table)
					auto con_res = details::qvpn_connect_(sock, connection_data.remote_addr, connection_data.remote_port);
					//printf("Repair connect\n");
					if (!con_res.success)
						return SocketRepairStatus{ false, con_res.status, strerror(con_res.status) };

					// set state to estabilished
					int state = TCP_ESTABLISHED; // = 6
					//printf("Set state to estabilished\n");
					if (setsockopt(sock, SOL_TCP, TCP_REPAIR, &state, sizeof(state)) < 0)
						return SocketRepairStatus{ false, errno, strerror(errno) };

					// 7. turn off repair mode
					repair = 0;
					//printf("Set repair mode off\n");
					if (setsockopt(sock, SOL_TCP, TCP_REPAIR, &repair, sizeof(repair)) < 0)
						return SocketRepairStatus{ false, errno, strerror(errno) };

					return QVPN::Core::SocketRepairStatus{ true, 0, strerror(errno) };
				}
			};


			template<>
			class SocketAppendToConnection<TransportProtocol::UDP>
			{
			public:
				QVPN::Core::SocketRepairStatus operator()(SOCKET& sock, const QVPNSocketData& connection_data)
				{
					return QVPN::Core::SocketRepairStatus{ true, 0, ""};
				}
			};

		}


		class QVPN_Socket
		{
		public:
			static constexpr int buffer_size = 1 << 16;
			using SocketFilter = QVPN_SocketFilter;
			using SocketHandle = SOCKET;
			using SocketFlags = QVPN_SocketFlags;
			using SocketReturnCodes = QVPN_SocketCodes;

		private:
			SOCKET socket_;

			QVPNSocketData socket_data_{};

			using TransportProtocol = QVPN::Core::TransportProtocol;
			using QVPNSocketSettings = QVPN::Core::QVPNSocketSettings;
			using ReceiveData = QVPN::Core::ReceiveData;
			using SafeReceiveSignal = QVPN::Core::SafeReceiveSignal;

			template <class AppLevelProtoTemplate>
			using SafeReceiveData = QVPN::Core::SafeReceiveData<AppLevelProtoTemplate>;

		public:

			QVPN_Socket();

			QVPN_Socket(int sock_family, int sock_type, int sock_proto);
			QVPN_Socket(const QVPN_Socket& other) noexcept;
			QVPN_Socket& operator=(const QVPN_Socket& other) noexcept;
			QVPN_Socket(QVPN_Socket&& other) noexcept;
			QVPN_Socket& operator=(QVPN_Socket&& other) noexcept;

			QVPN_Socket(SOCKET socket, QVPN::Core::IPv4Address remote_addr, UShort remote_port, QVPN::Core::IPv4Address local_addr, UShort local_port, TransportProtocol transport_proto);
			QVPN_Socket(SOCKET socket, QVPN::Core::IPv6Address remote_addr, UShort remote_port, QVPN::Core::IPv6Address local_addr, UShort local_port, TransportProtocol transport_proto);
			QVPN_Socket(SOCKET socket, QVPN::Core::NetAddr remote_addr, UShort remote_port, QVPN::Core::NetAddr local_addr, UShort local_port, TransportProtocol transport_proto);

			template<class ... Args>
			void create_socket_by_args(Args&& ... args)
			{
				socket_ = socket(std::forward<Args>(args)...);
			}

			bool is_valid() const;
			const QVPNSocketData& get_socket_data() const;

			template <QVPN::Core::is_addr Addr>
			QVPN::Core::NetStatus connect(const Addr& addr, const UShort port)
			{
				QVPN::Core::NetStatus status{};
				QVPN::Core::NetData data{};
				status.success = false;

				data = QVPN::NetTools::details::qvpn_connect_(socket_, addr, port);
				status.status = data.status;
				status.success = data.success;

				if (status.success) {
					socket_data_.net_proto = data.addr.get_addr_family();
					socket_data_.remote_port = port;
					socket_data_.remote_addr = addr;
					socket_data_.local_port = data.port;
					socket_data_.local_addr = data.addr;
				}
				return status;
			}
			
			template <QVPN::Core::is_addr Addr>
			QVPN::Core::NetStatus reconnect(const Addr& addr, const UShort port)
			{
				if (check_connected())
				{
					shutdown();
					close_socket();

					QVPNMetaSocketData meta{};
					socket_ = socket(meta.get_socket_family(socket_data_.local_addr.get_addr_family()), meta.get_socket_type(socket_data_.transport_proto), meta.get_socket_proto(socket_data_.transport_proto));
				}
				return connect<Addr>(addr, port);
			}

			template <QVPN::Core::is_addr Addr>
			QVPN::Core::NetStatus bind(const Addr& addr, const UShort port)
			{
				QVPN::Core::NetStatus status{};
				QVPN::Core::NetData data{};
				
				data = QVPN::NetTools::details::qvpn_bind_(socket_, addr, port);

				status.status = data.status;
				status.success = data.success;

				if (status.success) {
					socket_data_.net_proto = addr.get_addr_family();
					socket_data_.remote_port = port;
					socket_data_.remote_addr = addr;
					socket_data_.local_port = data.port;
					socket_data_.local_addr = data.addr;
				}

				return status;
			}

			template <QVPN::Core::is_addr Addr>
			QVPN_Socket accept()
			{
				return QVPN::NetTools::details::SocketAccept<QVPN::Core::NetProtocol::NET_UNDEFINED, Addr, QVPN_Socket>{}(socket_, socket_data_.local_addr.get_addr_family(), socket_data_.transport_proto);
			}

			QVPN::Core::NetStatus listen(int con_limit = SOMAXCONN);

			QVPN::Core::NetStatus send(const UByte* begin, const UByte* end, int flags = 0);

			ReceiveData receive(int flags = 0);

			QVPN::Core::NetStatus disconnect() const;

			bool check_connected() const;

			void disconnect_if_connected() const;

			QVPN::Core::NetStatus shutdown();

			void close_socket() const;

			const QVPN::Core::NetAddr& get_local_addr() const
			{
				return socket_data_.local_addr;
			}

			UShort get_local_port() const
			{
				return socket_data_.local_port;
			}

			const QVPN::Core::NetAddr& get_remote_addr() const
			{
				return socket_data_.remote_addr;
			}

			UShort get_remote_port() const
			{
				return socket_data_.remote_port;
			}

			TransportProtocol get_transport_protocol() const
			{
				return socket_data_.transport_proto;
			}

			void apply_settings(const QVPNSocketSettings& settings)
			{
				// IP_HDRINCL WORK ONLY FOR RAW SOCKETS

				constexpr int microsecs_in_sec = 1'000'000;

				int timeout = settings.receive_timeout_ms();
				timeval tv;
				tv.tv_sec = timeout / microsecs_in_sec;
				tv.tv_usec = timeout % microsecs_in_sec;
				int optlen = sizeof(tv);
				if (setsockopt(socket_, SOL_SOCKET, SO_RCVTIMEO, &tv, optlen) == -1)
				{
					perror("Failed to apply timeout option to socket");
				}

				int no_delay = static_cast<int>(settings.tcp_no_delay());
				if (setsockopt(socket_, IPPROTO_TCP, TCP_NODELAY, &no_delay, sizeof(no_delay)))
				{
					perror("Failed to apply TCP_NO_DELAY option to socket");
				}
			}

			template <QVPN::Core::is_addr Addr>
			QVPN::Core::NetStatus send_to(const QVPN::Core::NetAddr& addr, const UShort port, const UByte* begin, const UByte* end, int flags = 0)
			{
				return NetTools::details::SocketSendTo<QVPN::Core::NetProtocol::NET_UNDEFINED, Addr, QVPN_Socket>{}(socket_, addr.get_addr_family(), addr, port, begin, end, flags);
			}

			template <QVPN::Core::is_addr Addr>
			QVPN::Core::ReceiveDataWInfo<Addr> recv_from(int flags = 0)
			{
				auto& addr = get_local_addr();
				return NetTools::details::SocketRecvFrom<QVPN::Core::NetProtocol::NET_UNDEFINED, Addr, QVPN_Socket>{}(socket_, addr.get_addr_family(), flags);
			}

			// Return full app level data
			template <QVPN::Core::is_proto_template AppLevelProtoTemplate>
			SafeReceiveData<AppLevelProtoTemplate> safe_recv(int flags = 0)
			{
				int num_tries = 20;
				SafeReceiveData<AppLevelProtoTemplate> sf_data{};
				SafeReceiveSignal signal = SafeReceiveSignal::SFR_NO_DATA;
				while (signal != SafeReceiveSignal::SFR_FULL_DATA && signal != SafeReceiveSignal::SFR_ERROR && num_tries > 0)
				{
					auto data = receive(flags);
					sf_data.add_status(data.status);
					if (!data.status.success)
					{
						num_tries--;
						continue;
					}
					signal = sf_data.add_objects_and_validate(signal, data.data.data(), data.data.data() + data.size);
				}
				return sf_data;
			}

			QVPN::Core::SocketRepairStatus append_socket_to_connection(const QVPNSocketData& connection_data, UInt local_isn, UInt remote_isn);

			SocketHandle get_socket_handle() const;

			ULong get_socket_cookie() const;

		};


		class QVPN_RawSocket
		{
		public:
			static constexpr int buffer_size = 1 << 16;
			using SocketFilter = QVPN_SocketFilter;
			using SocketHandle = SOCKET;

			using SocketFlags = QVPN_SocketFlags;
			using SocketReturnCodes = QVPN_SocketCodes;

		private:

			SOCKET socket_;

			QVPNSocketData socket_data_{};

			using TransportProtocol = QVPN::Core::TransportProtocol;
			using QVPNSocketSettings = QVPN::Core::QVPNSocketSettings;
			using ReceiveData = QVPN::Core::ReceiveData;
			using ReceiveDataEx = QVPN::Core::ReceiveDataEx;
			using SafeReceiveSignal = QVPN::Core::SafeReceiveSignal;

			template <class AppLevelProtoTemplate>
			using SafeReceiveData = QVPN::Core::SafeReceiveData<AppLevelProtoTemplate>;
			using ObjectsBuffer = QVPN::Core::ObjectsBuffer;
			using ObjectsBufferView = QVPN::Core::ObjectsBufferView;

		public:

			QVPN_RawSocket();

			QVPN_RawSocket(int sock_family, int sock_type, int sock_proto);
			QVPN_RawSocket(const QVPN_RawSocket& other) noexcept;
			QVPN_RawSocket& operator=(const QVPN_RawSocket& other) noexcept;
			QVPN_RawSocket(QVPN_RawSocket&& other) noexcept;
			QVPN_RawSocket& operator=(QVPN_RawSocket&& other) noexcept;

			QVPN_RawSocket(SOCKET socket, QVPN::Core::IPv4Address remote_addr, UShort remote_port, QVPN::Core::IPv4Address local_addr, UShort local_port, TransportProtocol transport_proto);
			QVPN_RawSocket(SOCKET socket, QVPN::Core::IPv6Address remote_addr, UShort remote_port, QVPN::Core::IPv6Address local_addr, UShort local_port, TransportProtocol transport_proto);
			QVPN_RawSocket(SOCKET socket, QVPN::Core::NetAddr remote_addr, UShort remote_port, QVPN::Core::NetAddr local_addr, UShort local_port, TransportProtocol transport_proto);

			template<class ... Args>
			void create_socket_by_args(Args&& ... args)
			{
				socket_ = socket(std::forward<Args>(args)...);
			}

			bool is_valid() const;
			const QVPNSocketData& get_socket_data() const;

			template <QVPN::Core::is_addr Addr>
			QVPN::Core::NetStatus connect(const Addr& addr, const UShort port)
			{
				QVPN::Core::NetStatus status{};
				QVPN::Core::NetData data{};
				status.success = false;
				data = QVPN::NetTools::details::qvpn_connect_(socket_, addr, port);
				status.status = data.status;
				status.success = data.success;

				if (status.success) {
					socket_data_.net_proto = data.addr.get_addr_family();
					socket_data_.remote_port = port;
					socket_data_.remote_addr = addr;
					socket_data_.local_port = data.port;
					socket_data_.local_addr = data.addr;
				}
				return status;
			}

			template <QVPN::Core::is_addr Addr>
			QVPN::Core::NetStatus reconnect(const Addr& addr, const UShort port)
			{
				if (check_connected())
				{
					shutdown();
					close_socket();

					QVPNMetaSocketData meta{};
					socket_ = socket(meta.get_socket_family(socket_data_.local_addr.get_addr_family()), meta.get_raw_socket_type(socket_data_.transport_proto), meta.get_raw_socket_proto(socket_data_.transport_proto));
				}
				return connect<Addr>(addr, port);
			}

			template <QVPN::Core::is_addr Addr>
			QVPN::Core::NetStatus bind(const Addr& addr, const UShort port)
			{
				QVPN::Core::NetStatus status{};
				QVPN::Core::NetData data{};
				data = QVPN::NetTools::details::qvpn_bind_(socket_, addr, port);

				status.status = data.status;
				status.success = data.success;

				if (status.success) {
					socket_data_.net_proto = data.addr.get_addr_family();
					socket_data_.remote_port = port;
					socket_data_.remote_addr = addr;
					socket_data_.local_port = data.port;
					socket_data_.local_addr = data.addr;
				}

				return status;
			}

			template <QVPN::Core::is_addr Addr>
			QVPN_RawSocket accept()
			{
				return QVPN::NetTools::details::SocketAccept<QVPN::Core::NetProtocol::NET_UNDEFINED, Addr, QVPN_RawSocket>{}(socket_, socket_data_.local_addr.get_addr_family(), socket_data_.transport_proto);
			}

			QVPN::Core::NetStatus listen(int con_limit = SOMAXCONN);

			QVPN::Core::NetStatus send_msg(const UByte* begin, const UByte* end, int flags = 0);
			QVPN::Core::NetStatus send_mmsg(const ObjectsBufferView& buffer, int flags = 0);
			QVPN::Core::NetStatus safe_send_mmsg(ObjectsBufferView& buffer, int flags = 0, int num_tries = 20);

			QVPN::Core::NetStatus send_mmsg(const ObjectsBuffer& buffer, int flags = 0);
			QVPN::Core::NetStatus safe_send_mmsg(ObjectsBuffer& buffer, int flags = 0, int num_tries = 20);

			QVPN::Core::NetStatus send(const UByte* begin, const UByte* end, int flags = 0);

			ReceiveData receive(int flags = 0);

			ReceiveData recv_msg(int flags = 0);
			ReceiveDataEx recv_mmsg(size_t max_packets = 3, size_t packet_size = USHRT_MAX, int flags = MSG_WAITFORONE);

			QVPN::Core::NetStatus disconnect() const;

			bool check_connected() const;

			void disconnect_if_connected() const;

			QVPN::Core::NetStatus shutdown();

			void close_socket() const;

			const QVPN::Core::NetAddr& get_local_addr() const
			{
				return socket_data_.local_addr;
			}

			UShort get_local_port() const
			{
				return socket_data_.local_port;
			}

			const QVPN::Core::NetAddr& get_remote_addr() const
			{
				return socket_data_.remote_addr;
			}

			UShort get_remote_port() const
			{
				return socket_data_.remote_port;
			}

			TransportProtocol get_transport_protocol() const
			{
				return socket_data_.transport_proto;
			}

			void apply_settings(const QVPNSocketSettings& settings)
			{
				constexpr int microsecs_in_sec = 1'000'000;

				char optval = static_cast<char>(settings.ip_header());
				int optlen = sizeof(optval);
				if (setsockopt(socket_, IPPROTO_IP, IP_HDRINCL, &optval, optlen) == -1)
				{
					perror("Failed to apply IP_HDRINCL to raw socket");
				}

				int timeout = settings.receive_timeout_ms();
				timeval tv;
				tv.tv_sec = timeout / microsecs_in_sec;
				tv.tv_usec = timeout % microsecs_in_sec;
				optlen = sizeof(tv);
				if (setsockopt(socket_, SOL_SOCKET, SO_RCVTIMEO, &tv, optlen) == -1)
				{
					perror("Failed to apply timeout option to raw socket");
				}

				// TCP NO DELAY DONT WORK ON RAW SOCKETS
			}

			template <QVPN::Core::is_addr Addr>
			QVPN::Core::NetStatus send_to(const Addr& addr, const UShort port, const UByte* begin, const UByte* end, int flags = 0)
			{
				return NetTools::details::SocketSendTo<QVPN::Core::NetProtocol::NET_UNDEFINED, Addr, QVPN_RawSocket>{}(socket_, addr.get_addr_family(), addr, port, begin, end, flags);
			}

			template <QVPN::Core::is_addr Addr>
			QVPN::Core::ReceiveDataWInfo<Addr> recv_from(int flags = 0)
			{
				auto& addr = get_local_addr();
				return NetTools::details::SocketRecvFrom<QVPN::Core::NetProtocol::NET_UNDEFINED, Addr, QVPN_RawSocket>{}(socket_, addr.get_addr_family(), flags);
			}

			// Return full app level data
			template <QVPN::Core::is_proto_template NetLevelProtoTemplate, QVPN::Core::is_proto_template TransportLevelProtoTemplate, QVPN::Core::is_proto_template AppLevelProtoTemplate>
			SafeReceiveData<AppLevelProtoTemplate> safe_recv(int flags = 0)
			{
				int num_tries = 20;
				SafeReceiveData<AppLevelProtoTemplate> sf_data{};
				SafeReceiveSignal signal = SafeReceiveSignal::SFR_NO_DATA;
				while (signal != SafeReceiveSignal::SFR_FULL_DATA && signal != SafeReceiveSignal::SFR_ERROR && num_tries > 0)
				{
					auto data = receive(flags);
					sf_data.add_status(data.status);
					if (!data.status.success)
					{
						num_tries--;
						continue;
					}
					signal = sf_data.add_objects_and_validate(signal, data.data.data(), data.data.data() + data.size);
				}

				return sf_data;
			}

			SocketHandle get_socket_handle() const;

			ULong get_socket_cookie() const;

		};


		// TODO: добавить получение локального/удаленного адреса сюда и убрать из send
		class SocketInfo
		{
			using UInt = QVPN::Core::BaseTypes::UInt;


			template <class Socket, QVPN::Core::is_addr Addr, QVPN::Core::is_socket_filter SocketFilter>
				requires QVPN::Core::is_socket<Socket, Addr> || QVPN::Core::is_raw_socket<Socket, Addr, SocketFilter>
			UInt get_socket_mtu_ipv4(const Socket& socket)
			{
				int mtu = 0;
				socklen_t len = sizeof(mtu);
				if (getsockopt(socket.get_socket_handle(), IPPROTO_IP, IP_MTU, &mtu, &len) < 0) {
					return -1;
				}
				return mtu;
			}

		public:

			template <class Socket, QVPN::Core::is_addr Addr, QVPN::Core::is_socket_filter SocketFilter>
			requires QVPN::Core::is_socket<Socket, Addr> || QVPN::Core::is_raw_socket<Socket, Addr, SocketFilter>
			UInt get_socket_mtu(const Socket& socket)
			{

				auto net = socket.get_net_proto();

				switch (net)
				{
				case NetProtocol::IPv4:
					return get_socket_mtu_ipv4(socket);
				case NetProtocol::IPv6:
					return -1;
				case NetProtocol::NET_UNDEFINED:
					return -1;
				default:
					return -1;
				}
			}

		};


	}

}
