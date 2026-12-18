#pragma once
#include <qvpn_general.hpp>
#include <array>
#include <unordered_map>
#include <iterator>
#include <iostream>
#include <sstream>
#include <format>


namespace QVPN
{
	namespace Core
	{

		namespace BaseTypes
		{
			using Byte = char;
			using UByte = unsigned char;
			using UShort = unsigned short;
			using UInt = unsigned int;
			using ULong = unsigned long long;
			using Long = long long;
			using ubyte_const_iter = std::vector<unsigned char>::const_iterator;
		}

		class QVPNLib
		{
			using UInt = BaseTypes::UInt;

			static constexpr std::string_view lib_name_ = "QVPN Library/Framework";
			static constexpr std::string_view short_lib_name_ = "QVPN Lib";

			static constexpr UInt major_ver_ = 0;
			static constexpr UInt minor_ver_ = 1;
			static constexpr UInt patch_ver_ = 2;

			static constexpr std::string_view major_name_ = "alpha";
			static constexpr std::string_view minor_name_ = "Galaxy";
			static constexpr std::string_view patch_name_ = "stable";

			static constexpr UInt last_compatible_major_ver_ = 0;
			static constexpr UInt last_compatible_minor_ver_ = 1;
			static constexpr UInt last_compatible_patch_ver_ = 0;

		private:
			template<typename T>
			constexpr static std::string u_number_to_string(T value)
			{
				T temp = value;
				constexpr UInt max_size = 20; //(максимум 20 цифр для 64 - битного числа)

				// Обрабатываем 0 отдельно
				if (temp == 0) {
					return "0";
				}

				// Создаем строку из буфера
				std::string result;
				while (temp != 0) {
					auto t = temp % 10;
					temp /= 10;
					result += static_cast<UInt>(t);
				}

				return result;
			}


		public:
			consteval std::string_view get_short_library_name() const;
			consteval std::string_view get_library_name() const;
			consteval UInt get_major_version() const;
			consteval UInt get_minor_version() const;
			consteval UInt get_patch_version() const;
			consteval std::string_view get_major_name() const;
			consteval std::string_view get_minor_name() const;
			consteval std::string_view get_patch_name() const;
			consteval std::string get_full_name() const;
			constexpr std::string get_library_version() const;
			constexpr std::string get_full_library_name() const;
			consteval bool is_compatible(UInt major, UInt minor, UInt patch) const;
		};


		enum LoggerVerboseLevel : BaseTypes::UByte
		{
			SILENCE = 0,

			IMPORTANT = 0x1, // success and fails
			WARNING = 0x2,  // warnings
			INFO = 0x4, // info

			IMPORTANT_AND_WARNING = IMPORTANT | WARNING,
			WARNING_AND_INFO = WARNING | INFO,
			IMPORTANT_AND_INFO = IMPORTANT | INFO,

			ALL = IMPORTANT | WARNING | INFO
		};


		namespace details
		{
			class DummyArg {};
			class DummyArg1 {};
			class DummyArg2 {};
		}

		template <class LoggerImpl>
		concept is_logger =
			requires (LoggerImpl l, std::string_view data, LoggerVerboseLevel level, details::DummyArg arg1, details::DummyArg1 arg2, details::DummyArg2 arg3) {

				{ l.info(data, arg1, arg2, arg3) } -> std::same_as<void>;
				{ l.important_info(data, arg1, arg2, arg3) } -> std::same_as<void>;

				{ l.success(data, arg1, arg2, arg3) } -> std::same_as<void>;
				{ l.important_success(data, arg1, arg2, arg3) } -> std::same_as<void>;

				{ l.fail(data, arg1, arg2, arg3) } -> std::same_as<void>;
				{ l.important_fail(data, arg1, arg2, arg3) } -> std::same_as<void>;

				{ l.warning(data, arg1, arg2, arg3) } -> std::same_as<void>;
				{ l.important_warning(data, arg1, arg2, arg3) } -> std::same_as<void>;

				{ l.simple_print(data, arg1, arg2, arg3) } -> std::same_as<void>;
				{ l.important_print(data, arg1, arg2, arg3) } -> std::same_as<void>;


				{ l.set_prefix(data) } -> std::same_as<void>;
				{ l.clear_prefix() } -> std::same_as<void>;
		};


		enum class QVPNPlatform
		{
			WINDOWS = 0,
			LINUX = 1,
			ANDROID = 2,
		};

		enum QVPNAppType
		{
			UNDEFINED = -1,
			CLIENT = 0,
			SERVER = 1

		};

		enum QVPNClientWorkMode
		{
			CLIENT_VPN = 0, // vpn mode
			CLIENT_PROXY_NODE = 1, // send data through server proxy node, no traffic modification
			CLIENT_ANTI_DPI_NODE = 2, // send data through server proxy node with "broken" headers
			CLIENT_ANTI_DPI = 3, // dpi bypass, works without server
			CLIENT_DPI_TERROR = 99, // DPI Terror mode, spam packets (must use for turn on bypass mode on DPI, needed many many many clients\servers with this mode)
		};

		enum QVPNServerWorkMode
		{
			SERVER_VPN = 0, // vpn mode
			SERVER_PROXY_NODE = 1, // receive data from client with CLIENT_PROXY_NODE and resend to original destination
			SERVER_ANTI_DPI_NODE = 2, // receive data from client with CLIENT_ANTI_DPI_NODE, fix packet and send to original destination
			SERVER_DPI_TERROR = 99, // DPI Terror mode, spam packets (must use for turn on bypass mode on DPI, needed many many many clients\servers with this mode)
		};

	}

}

namespace std {
	template<>
	struct hash<QVPN::Core::QVPNClientWorkMode> {
		size_t operator()(const QVPN::Core::QVPNClientWorkMode& obj) const {
			return hash<int>()(static_cast<int>(obj));
		}
	};

	template<>
	struct hash<QVPN::Core::QVPNServerWorkMode> {
		size_t operator()(const QVPN::Core::QVPNServerWorkMode& obj) const {
			return hash<int>()(static_cast<int>(obj));
		}
	};
}

namespace QVPN {

	namespace Core {


		class QVPNModeVerbose
		{
		private:
			static inline std::unordered_map<QVPNClientWorkMode, std::string_view> client_verboses_ = { {QVPNClientWorkMode::CLIENT_VPN, "QVPN Mode"}, {QVPNClientWorkMode::CLIENT_PROXY_NODE, "Proxy Mode"},
				{QVPNClientWorkMode::CLIENT_ANTI_DPI_NODE, "Anti DPI through server Mode"}, {QVPNClientWorkMode::CLIENT_ANTI_DPI, "Anti DPI Mode"}, {QVPNClientWorkMode::CLIENT_DPI_TERROR, "DPI Terror Mode"} };

			static inline std::unordered_map<std::string_view, QVPNClientWorkMode> client_modes_ = { {"QVPN Mode", QVPNClientWorkMode::CLIENT_VPN}, {"Proxy Mode", QVPNClientWorkMode::CLIENT_PROXY_NODE},
				{"Anti DPI through server Mode", QVPNClientWorkMode::CLIENT_ANTI_DPI_NODE}, {"Anti DPI Mode", QVPNClientWorkMode::CLIENT_ANTI_DPI}, {"DPI Terror Mode", QVPNClientWorkMode::CLIENT_DPI_TERROR} };

			static inline std::unordered_map<QVPNServerWorkMode, std::string_view> server_verboses_ = { {QVPNServerWorkMode::SERVER_VPN, "QVPN Mode"}, {QVPNServerWorkMode::SERVER_PROXY_NODE, "Proxy Mode"},
				{QVPNServerWorkMode::SERVER_ANTI_DPI_NODE, "Anti DPI server Mode"}, {QVPNServerWorkMode::SERVER_DPI_TERROR, "DPI Terror Mode"} };

			static inline std::unordered_map<std::string_view, QVPNServerWorkMode> server_modes_ = { {"QVPN Mode", QVPNServerWorkMode::SERVER_VPN,}, {"Proxy Mode", QVPNServerWorkMode::SERVER_PROXY_NODE},
				{"Anti DPI server Mode", QVPNServerWorkMode::SERVER_ANTI_DPI_NODE}, {"DPI Terror Mode", QVPNServerWorkMode::SERVER_DPI_TERROR} };

		public:

			static std::string_view get_client_mode_verbose(QVPNClientWorkMode mode);
			static std::string_view get_server_mode_verbose(QVPNServerWorkMode mode);

			static QVPNClientWorkMode get_client_mode_by_verbose(std::string_view mode);
			static QVPNServerWorkMode get_server_mode_by_verbose(std::string_view mode);
		};


		// only ip4 and ip6
		enum NetProtocol : BaseTypes::UByte
		{
			IPv4 = 4,
			IPv6 = 6,
			NET_UNDEFINED = 255
		};

		// only tcp and udp
		enum TransportProtocol : BaseTypes::UByte
		{
			TCP = 6,
			UDP = 17,
			TRANSPORT_UNDEFINED = 255,
		};

		template <class AddrType>
		concept is_addr =
			requires (AddrType addr) {

			typename AddrType::AddrBytes_t;
			typename AddrType::AddrInt_t;

			//{ AddrType::get_addr_family() } -> std::same_as<int>;
			{ addr.get_addr_family() } -> std::same_as<NetProtocol>;
			{ addr.to_bytes() } -> std::same_as<typename AddrType::AddrBytes_t>;
			{ addr.to_string() } -> std::same_as<std::string>;
			{ addr.to_uint() } -> std::same_as<typename AddrType::AddrInt_t>;

			{ addr.get_addr_size() } -> std::same_as<size_t>;

		};


		template <class ByteImpl>
		concept is_byte = std::is_same_v<ByteImpl, BaseTypes::UByte> || std::is_same_v<ByteImpl, BaseTypes::Byte> || std::is_same_v<ByteImpl, const BaseTypes::UByte> || std::is_same_v<ByteImpl, const BaseTypes::Byte>;

		class IPv4Address
		{

		public:

			using UByte = Core::BaseTypes::UByte;
			using AddrBytes_t = std::array<UByte, 4>;
			using AddrInt_t = BaseTypes::UInt;

		private:

			AddrBytes_t ip_{};

		public:
			// default construct is INADDR_ANY
			IPv4Address();

			template<std::random_access_iterator Iter>
			IPv4Address(Iter begin, Iter end)
			{
				std::copy(begin, end, ip_.begin());
			}

			IPv4Address(AddrBytes_t data);
			IPv4Address(std::string_view data);
			IPv4Address(std::initializer_list<UByte> list);
			IPv4Address(AddrInt_t data);
			IPv4Address(UByte first, UByte second, UByte third, UByte four);
			IPv4Address(const IPv4Address& other);
			IPv4Address(IPv4Address&& other);
			IPv4Address& operator=(const IPv4Address& other);
			IPv4Address& operator=(IPv4Address&& other);
			IPv4Address& operator=(const AddrBytes_t& other);
			IPv4Address& operator=(AddrBytes_t&& other);

			UByte operator[](int elem) const;

			bool operator==(const IPv4Address& other) const;

			//static consteval int get_addr_family();
			NetProtocol get_addr_family() const;
			size_t get_addr_size() const;

			AddrBytes_t to_bytes() const;
			std::string to_string() const;
			AddrInt_t to_uint() const;

			~IPv4Address();


		};


		class IPv6Address
		{
		public:

			using UByte = Core::BaseTypes::UByte;
			using AddrBytes_t = std::array<UByte, 16>;
			using AddrInt_t = std::array<UByte, 16>;

		private:

			AddrBytes_t ip_{};

		public:

			// default construct is IN6ADDR_ANY
			IPv6Address();

			template <std::random_access_iterator Iter>
			IPv6Address(Iter begin, Iter end)
			{
				std::copy(begin, end, ip_.begin());
			}

			IPv6Address(AddrBytes_t data);
			IPv6Address(std::initializer_list<UByte> list);
			IPv6Address(UByte data[16]);
			IPv6Address(std::string_view data);

			//static consteval int get_addr_family();
			NetProtocol get_addr_family() const;
			size_t get_addr_size() const;

			AddrBytes_t to_bytes() const;
			std::string to_string() const;
			AddrInt_t to_uint() const;
		};

		// no type addr
		class NetAddr
		{
		public:

			using UByte = Core::BaseTypes::UByte;
			using AddrBytes_t = std::vector<UByte>;
			using AddrInt_t = Core::BaseTypes::UInt;

		private:

			AddrBytes_t ip_{};

		public:
			// default construct is INADDR_ANY/IN6ADDR_ANY
			NetAddr();

			template <is_byte ... Byte>
			NetAddr(Byte&& ... bytes)
			{
				((ip_.push_back(bytes)), ...);
			}

			template <std::random_access_iterator Iter>
			NetAddr(Iter begin, Iter end)
			{
				std::copy(begin, end, std::back_inserter(ip_));
			}

			NetAddr(AddrBytes_t data);
			NetAddr(std::initializer_list<UByte> list);
			NetAddr(AddrInt_t data);
			NetAddr(const IPv4Address& data);
			NetAddr(const IPv6Address& data);
			NetAddr(std::string_view data);

			NetAddr(const NetAddr& other);
			NetAddr(NetAddr&& other) noexcept;

			NetAddr& operator=(const NetAddr& other);
			NetAddr& operator=(NetAddr&& other) noexcept;

			size_t get_addr_size() const;
			NetProtocol get_addr_family() const;

			IPv4Address to_ipv4() const;
			IPv6Address to_ipv6() const;

			UByte operator[](int elem) const;

			AddrBytes_t to_bytes() const;
			std::string to_string() const;
			AddrInt_t to_uint() const;

			bool operator==(const NetAddr& other) const;
		};


		struct NetAddrHasher
		{
			size_t operator()(const NetAddr& addr) const
			{
				return std::hash<std::string>()(addr.to_string());
			}
		};
	}
}

// hash impl for whitelist
namespace std
{
	template<>
	struct hash<QVPN::Core::IPv4Address> {
		size_t operator()(const QVPN::Core::IPv4Address& obj) const {
			return hash<std::string>()(obj.to_string());
		}
	};

}


namespace QVPN {

	namespace Core {


		template <typename T>
		concept is_adapter_driver =
			requires(T t) {

			typename T::AdapterList_t;
			typename T::Adapter_t;
			typename T::AdapterHandle_t;

			{ t.create_adapter_ipv4() } -> std::same_as<void>;
			{ t.create_adapter_ipv4(std::declval<std::string_view>(), std::declval<std::string_view>(), std::declval<const QVPN::Core::IPv4Address&>()) } -> std::same_as<void>;
			{ t.get_ipv4_adapter() } -> std::same_as<std::shared_ptr<const typename T::Adapter_t>>;
			{ t.capture_adapter() } -> std::same_as<void>;
			{ t.close_adapter() } -> std::same_as<void>;
		};


		template <class T>
		concept is_net_driver =
			requires (T t) {

			typename T::Filter_t;

			{ t.init_driver(std::declval<const QVPN::Core::IPv4Address&>()) } -> std::same_as<void>;
			{ t.add_incoming_traffic_filter(std::declval<typename T::Filter_t>()) } -> std::same_as<void>;
			{ t.add_outgoing_traffic_filter(std::declval<typename T::Filter_t>()) } -> std::same_as<void>;
			{ t.start_capture_outgoing_traffic(std::declval<const QVPN::Core::IPv4Address&>(), std::declval<QVPN::Core::BaseTypes::ULong>()) } -> std::same_as<void>;
			{ t.start_capture_incoming_traffic(std::declval<const QVPN::Core::IPv4Address&>()) } -> std::same_as<void>;
			{ t.stop_capture_traffic() } -> std::same_as<void>;
		};


		template <class Filter>
		concept is_filter_type =
			requires (Filter f, typename Filter::Convertable_from_object c_f, typename Filter::Convertable_from_view c_fv) {

			typename Filter::Convertable_to_object;
			typename Filter::Convertable_to_view;
			typename Filter::Convertable_from_object;
			typename Filter::Convertable_from_view;

			{ f.operator&&(std::declval<const Filter&>()) } -> std::same_as<Filter&>;
			{ f.operator||(std::declval<const Filter&>()) } -> std::same_as<Filter&>;
			{ f.operator!() } -> std::same_as<Filter&>;
			{ Filter(c_f) };
			{ Filter(c_fv) };
			{ f.operator typename Filter::Convertable_to_object() };
			{ f.operator typename Filter::Convertable_to_view() };
		};


		template <class Filter>
		concept is_filter =
			requires (Filter f, Filter::Filter_t& ft_ref) {

			typename Filter::Filter_t;

			{ f.ipv4() } -> std::same_as<typename Filter::Filter_t>;
			{ f.ipv6() } -> std::same_as<typename Filter::Filter_t>;
			{ f.tcp() } -> std::same_as<typename Filter::Filter_t>;
			{ f.udp() } -> std::same_as<typename Filter::Filter_t>;
			{ f.source(std::declval<const IPv4Address&>()) } -> std::same_as<typename Filter::Filter_t>;
			{ f.dest(std::declval<const IPv4Address&>()) } -> std::same_as<typename Filter::Filter_t>;
			{ f.tcp_src_port(std::declval<unsigned int>()) } -> std::same_as<typename Filter::Filter_t>;
			{ f.tcp_dst_port(std::declval<unsigned int>()) } -> std::same_as<typename Filter::Filter_t>;
			{ f.udp_src_port(std::declval<unsigned int>()) } -> std::same_as<typename Filter::Filter_t>;
			{ f.udp_dst_port(std::declval<unsigned int>()) } -> std::same_as<typename Filter::Filter_t>;
			{ f.src_port(std::declval<unsigned int>()) } -> std::same_as<typename Filter::Filter_t>;
			{ f.dst_port(std::declval<unsigned int>()) } -> std::same_as<typename Filter::Filter_t>;
			{ f.custom_protocol(std::declval<unsigned int>()) } -> std::same_as<typename Filter::Filter_t>;
			{ f.outgoing_traffic() } -> std::same_as<typename Filter::Filter_t>;
			{ f.incoming_traffic() } -> std::same_as<typename Filter::Filter_t>;
			{ f.local_traffic() } -> std::same_as<typename Filter::Filter_t>;
			{ f.injected() } -> std::same_as<typename Filter::Filter_t>;
			{ f.expr(ft_ref) } -> std::same_as<typename Filter::Filter_t>;
		};


		struct NetStatus
		{
			bool success = false;
			int status = 0;
		};

		struct NetData
		{
			bool success;
			int status;
			NetAddr addr;
			BaseTypes::UShort port;
		};

		struct SocketRepairStatus
		{
			bool success;
			int status;
			std::string_view error_str;
		};

		template <class OStream>
		concept is_output_stream =
			requires (OStream os, std::string_view s) {
			os << s;
		};

		template <class FVPolicy, class OStream = std::stringstream>
		concept is_friendly_view_policy =
			requires (FVPolicy p, std::string_view v, OStream & os, std::string_view delim) {

			requires is_output_stream<OStream>;

		{ p.label(v, delim) } -> std::same_as<std::string>;
		{ p.label(os, v, delim) } -> std::same_as<void>;

		{ p.value(v, delim) } -> std::same_as<std::string>;
		{ p.value(os, v, delim) } -> std::same_as<void>;

		{ p.label_value(v, v, delim, delim) } -> std::same_as<std::string>;
		{ p.label_value(os, v, v, delim, delim) } -> std::same_as<void>;

		};


		enum class FriendlyViewPolicies : BaseTypes::UByte
		{
			FRIENDLY_VIEW_ONE_LINE = 0,
			FRIENDLY_VIEW_MULTIPLE_LINES = 1
		};


		template <FriendlyViewPolicies FVPolicy, is_output_stream OStream = std::stringstream>
		class FriendlyViewPolicy
		{
		public:

		};

		// one line spec
		template <is_output_stream OStream>
		class FriendlyViewPolicy<FriendlyViewPolicies::FRIENDLY_VIEW_ONE_LINE, OStream>
		{
		public:

			std::string label(std::string_view l, std::string_view delimiter = " ")
			{
				std::stringstream ss{};
				ss << l << ":" << delimiter;
				return ss.str();
			}

			void label(OStream& os, std::string_view l, std::string_view delimiter = " ")
			{
				os << l << ":" << delimiter;
			}

			std::string value(std::string_view v, std::string_view delimiter = " ")
			{
				std::stringstream ss{};
				ss << v << delimiter;
				return ss.str();
			}

			void value(OStream& os, std::string_view v, std::string_view delimiter = " ")
			{
				os << v << delimiter;
			}

			std::string label_value(std::string_view l, std::string_view v, std::string_view label_delimiter = " ", std::string_view value_delimiter = " ")
			{
				std::stringstream ss{};
				ss << l << ":" << label_delimiter << v << value_delimiter;
				return ss.str();
			}

			void label_value(OStream& os, std::string_view l, std::string_view v, std::string_view label_delimiter = " ", std::string_view value_delimiter = " ")
			{
				os << l << ":" << label_delimiter << v << value_delimiter;
			}

		};

		// multiple lines spec
		template <is_output_stream OStream>
		class FriendlyViewPolicy<FriendlyViewPolicies::FRIENDLY_VIEW_MULTIPLE_LINES, OStream>
		{
		public:

			std::string label(std::string_view l, std::string_view delimiter = " ")
			{
				std::stringstream ss{};
				ss << l << ":" << delimiter;
				return ss.str();
			}

			void label(OStream& os, std::string_view l, std::string_view delimiter = " ")
			{
				os << l << ":" << delimiter;
			}

			std::string value(std::string_view v, std::string_view delimiter = "")
			{
				std::stringstream ss{};
				ss << v << delimiter << std::endl;
				return ss.str();
			}

			void value(OStream& os, std::string_view v, std::string_view delimiter = "")
			{
				os << v << delimiter << std::endl;
			}

			std::string label_value(std::string_view l, std::string_view v, std::string_view label_delimiter = " ", std::string_view value_delimiter = "")
			{
				std::stringstream ss{};
				ss << l << ":" << label_delimiter << v << value_delimiter << std::endl;
				return ss.str();
			}

			void label_value(OStream& os, std::string_view l, std::string_view v, std::string_view label_delimiter = " ", std::string_view value_delimiter = "")
			{
				os << l << ":" << label_delimiter << v << value_delimiter << std::endl;
			}

		};


		struct QVPNServerSocketData
		{
			NetProtocol net_proto;
			TransportProtocol transport_proto;

			QVPN::Core::NetAddr client_local_addr;
			QVPN::Core::NetAddr server_local_addr;
			BaseTypes::UShort local_port;

			QVPN::Core::NetAddr remote_addr;
			BaseTypes::UShort remote_port;


			std::string to_string() const;
			std::string to_string_no_server_local_addr() const;

			// для std::unordered_map
			bool operator==(const QVPNServerSocketData& other) const
			{
				return net_proto == other.net_proto &&
					transport_proto == other.transport_proto &&
					client_local_addr == other.client_local_addr &&
					(server_local_addr == other.server_local_addr || server_local_addr == QVPN::Core::NetAddr{}) && // TODO: вот с этим что-то придумать, либо здесь, либо в server driver
					local_port == other.local_port &&
					remote_addr == other.remote_addr &&
					remote_port == other.remote_port;
			}

			template <is_friendly_view_policy FVPolicy = FriendlyViewPolicy<FriendlyViewPolicies::FRIENDLY_VIEW_ONE_LINE>>
			std::string to_friendly_view(FVPolicy p = FriendlyViewPolicy<FriendlyViewPolicies::FRIENDLY_VIEW_ONE_LINE>{}) const
			{
				std::stringstream ss{};

				auto ip_str = std::to_string(static_cast<BaseTypes::UInt>(net_proto));
				auto proto_str = std::to_string(static_cast<BaseTypes::UInt>(transport_proto));
				p.label_value(ss, "IP", ip_str);
				p.label_value(ss, "TProto", proto_str);

				auto local_str = std::format("{}:{}", client_local_addr.to_string(), local_port);
				p.label_value(ss, "Client local socket data", local_str);
				auto local_str1 = std::format("{}:{}", server_local_addr.to_string(), local_port);
				p.label_value(ss, "Server local socket data", local_str1);
				auto remote_str = std::format("{}:{}", remote_addr.to_string(), remote_port);
				p.label_value(ss, "Remote socket data", remote_str);
				return ss.str();
			}
		};


		struct QVPNServerSocketData_NoServerLocalAddrHasher
		{
			size_t operator()(const QVPNServerSocketData& data) const noexcept
			{
				return std::hash<std::string>()(data.to_string_no_server_local_addr());
			}
		};


		struct QVPNSocketData
		{
			NetProtocol net_proto;
			TransportProtocol transport_proto;

			QVPN::Core::NetAddr local_addr;
			BaseTypes::UShort local_port;

			QVPN::Core::NetAddr remote_addr;
			BaseTypes::UShort remote_port;

			std::string to_string() const;

			// для std::unordered_map
			bool operator==(const QVPNSocketData& other) const
			{
				return net_proto == other.net_proto &&
					transport_proto == other.transport_proto &&
					local_addr == other.local_addr &&
					local_port == other.local_port &&
					remote_addr == other.remote_addr &&
					remote_port == other.remote_port;
			}

			template <is_friendly_view_policy FVPolicy = FriendlyViewPolicy<FriendlyViewPolicies::FRIENDLY_VIEW_ONE_LINE>>
			std::string to_friendly_view(FVPolicy p = FriendlyViewPolicy<FriendlyViewPolicies::FRIENDLY_VIEW_ONE_LINE>{}) const
			{
				std::stringstream ss{};

				auto ip_str = std::to_string(static_cast<BaseTypes::UInt>(net_proto));
				auto proto_str = std::to_string(static_cast<BaseTypes::UInt>(transport_proto));
				p.label_value(ss, "IP", ip_str);
				p.label_value(ss, "TProto", proto_str);

				auto local_str = std::format("{}:{}", local_addr.to_string(), local_port);
				p.label_value(ss, "Local socket data", local_str);
				auto remote_str = std::format("{}:{}", remote_addr.to_string(), remote_port);
				p.label_value(ss, "Remote socket data", remote_str);
				return ss.str();
			}
		};


		class QVPNSocketSettings
		{
			bool ip_header_ = false;
			int recv_timeout_ = 0;
			bool tcp_no_delay_ = false;

		public:
			QVPNSocketSettings(bool ip_data = false, int receive_timeout_ms = 0, bool tcp_no_delay = false);
			bool ip_header() const;
			int receive_timeout_ms() const;
			bool tcp_no_delay() const;
		};


		struct ReceiveData
		{
			static constexpr BaseTypes::UInt buffer_size = 1 << 16;

			NetStatus status;
			BaseTypes::Long size;
			std::array<BaseTypes::UByte, buffer_size> data; // TODO: переделать на кучу
		};

		template <is_addr Addr>
		struct ReceiveDataWInfo : ReceiveData
		{
			Addr net_addr;
			BaseTypes::UShort port;
		};


		class ObjectsSeparator
		{
		protected:
			using SeparatorType = std::pair<size_t, size_t>;

			std::vector<SeparatorType> separators_{};

		public:

			ObjectsSeparator() = default;

			ObjectsSeparator(const ObjectsSeparator& other);
			ObjectsSeparator(ObjectsSeparator&& other) noexcept;

			ObjectsSeparator& operator=(const ObjectsSeparator& other);
			ObjectsSeparator& operator=(ObjectsSeparator&& other) noexcept;

		protected:

			size_t find_last_sep_by_size(size_t size) const;

			void add_object_separators(size_t offset, size_t size);
			void add_data_to_object_separators(size_t i, size_t size);
			void add_data_to_last_object_separators(size_t size);

			void split_last_object_separators(size_t size);

			size_t get_objects_num() const;

			size_t get_object_offset(size_t i) const;

			std::pair<size_t, size_t> get_objects_separators_by_num(size_t size) const;

			std::pair<size_t, size_t> get_object_separators(size_t i);
			std::pair<size_t, size_t> get_objects_separators_by_size(size_t size); // get objects from start

			std::pair<size_t, size_t> get_object_separators(size_t i) const;
			std::pair<size_t, size_t> get_objects_separators_by_size(size_t size) const; // get objects from start

			std::pair<size_t, size_t> get_last_object_separators();
			std::pair<size_t, size_t> get_last_object_separators() const;

			std::pair<size_t, size_t> get_first_object_separators();
			std::pair<size_t, size_t> get_first_object_separators() const;

			void pop_last_separators();
			void pop_first_separators();

			void pop_object_separators(size_t i);
			void pop_objects_separators(size_t size);
			void pop_separators_by_size(size_t size);

		};


		class ReceiveDataEx : ObjectsSeparator
		{
		private:
			using UByte = BaseTypes::UByte;

			NetStatus status_{};
			size_t real_size_ = 0;
			std::vector<UByte> data_{};

		public:

			ReceiveDataEx();
			ReceiveDataEx(size_t max_packets, size_t packet_size);
			ReceiveDataEx(size_t buffer_size);

			void add_data(UByte* begin, UByte* end);
			void add_raw_object(size_t offset, size_t size);
			void split_last_object(size_t size);
			UByte* get_raw_buffer_pointer();

			void set_status(NetStatus status);
			void add_status(NetStatus status);
			const NetStatus& get_status() const;

			std::pair<UByte*, UByte*> get_object(size_t i);
			std::pair<const UByte*, const UByte*> get_object(size_t i) const;

			size_t get_objects_num() const;

			std::pair<UByte*, UByte*> to_bytes();
			std::pair<const UByte*, const UByte*> to_bytes() const;

		};


		enum class BytesParseSignal
		{
			BP_FULL_OBJECT = 0,
			BP_NOT_FULL_OBJECT = 1,
			BP_FULL_OBJECT_AND_TAIL = 2,
			BP_NO_DATA = 3,
			BP_ERROR = 99
		};

		struct ProtoTemplateParseResult
		{
			BaseTypes::UByte* begin = nullptr; // object start
			BaseTypes::UByte* end = nullptr; // object end

			BytesParseSignal bp_signal = BytesParseSignal::BP_NO_DATA; // info signal
			BaseTypes::UByte* real_end = nullptr; // real size of input data
		};


		template <class ProtoTemplate>
		concept is_proto_template =
			requires (ProtoTemplate t, BaseTypes::UByte * b, BaseTypes::UByte * e) {

			ProtoTemplate{ b, e }; // constructable from (b, e)

			{ ProtoTemplate::bytes_parse(b, e) } -> std::same_as<ProtoTemplateParseResult>;
		};


		namespace details
		{
			using UByte = QVPN::Core::BaseTypes::UByte;

			class DummyNetLevelProtoTemplate
			{
			public:
				DummyNetLevelProtoTemplate(UByte* begin, UByte* end) {}

				static inline ProtoTemplateParseResult bytes_parse(UByte* begin, UByte* end) { return ProtoTemplateParseResult{}; };
			};


			class DummyTransportLevelProtoTemplate
			{
			public:
				DummyTransportLevelProtoTemplate(UByte* begin, UByte* end) {}

				static inline ProtoTemplateParseResult bytes_parse(UByte* begin, UByte* end) { return ProtoTemplateParseResult{}; };
			};


			class DummyAppLevelProtoTemplate
			{
			public:

				DummyAppLevelProtoTemplate(UByte* begin, UByte* end) {}

				static inline ProtoTemplateParseResult bytes_parse(UByte* begin, UByte* end) { return ProtoTemplateParseResult{}; };

			};
		};


		class ObjectsBuffer : ObjectsSeparator
		{
		private:
			using UByte = BaseTypes::UByte;

			std::vector<UByte> data_{};

		public:

			ObjectsBuffer() = default;

			// 1 object from this constructor
			ObjectsBuffer(UByte* begin, UByte* end);

			ObjectsBuffer(const ObjectsBuffer& other);
			ObjectsBuffer(ObjectsBuffer&& other) noexcept;

			ObjectsBuffer& operator=(const ObjectsBuffer& other);
			ObjectsBuffer& operator=(ObjectsBuffer&& other) noexcept;
			
			size_t get_objects_num() const;
			void add_object(UByte* begin, UByte* end);
			void add_data_to_object(size_t i, UByte* begin, UByte* end);
			void add_data_to_last_object(UByte* begin, UByte* end);

			void split_last_object(size_t size);

			size_t get_object_offset(size_t i) const;
			size_t get_full_size() const;

			std::pair<UByte*, UByte*> get_object(size_t i);
			std::pair<const UByte*, const UByte*> get_object(size_t i) const;
			
			std::vector<UByte> get_object_data(size_t i) const;

			std::pair<UByte*, UByte*> get_objects_by_size(size_t size);
			std::pair<const UByte*, const UByte*> get_objects_by_size(size_t size) const;

			std::pair<UByte*, UByte*> get_objects_by_num(size_t size);
			std::pair<const UByte*, const UByte*> get_objects_by_num(size_t size) const;

			std::vector<UByte> get_objects_data_by_size(size_t size) const;

			std::pair<UByte*, UByte*> get_last_object();
			std::pair<const UByte*, const UByte*> get_last_object() const;

			std::vector<UByte> get_last_object_data() const;

			void weak_pop_last();
			void weak_pop_first();

			void weak_pop_by_size(size_t size);
			void weak_pop_objects(size_t size);

			void pop_last();
			void pop_first();

			void pop(size_t i);
			void pop_by_size(size_t size);
			void pop_objects(size_t size);

			void clear_weak_pop();

			std::pair<UByte*, UByte*> to_bytes();
			std::pair<const UByte*, const UByte*> to_bytes() const;

		};


		class ObjectsBufferView : ObjectsSeparator
		{
		private:
			using UByte = BaseTypes::UByte;

			UByte* data_ = nullptr;
			size_t data_size_ = 0;

		public:

			ObjectsBufferView() = default;

			// 1 object from this constructor
			ObjectsBufferView(UByte* begin, UByte* end);

			ObjectsBufferView(const ObjectsBufferView& other);
			ObjectsBufferView(ObjectsBufferView&& other) noexcept;

			ObjectsBufferView& operator=(const ObjectsBufferView& other);
			ObjectsBufferView& operator=(ObjectsBufferView&& other) noexcept;

			size_t get_objects_num() const;
			void add_object(UByte* begin, UByte* end);
			void add_data_to_object(size_t i, UByte* begin, UByte* end);
			void add_data_to_last_object(UByte* begin, UByte* end);

			void split_last_object(size_t size);

			size_t get_object_offset(size_t i) const;
			size_t get_full_size() const;

			std::pair<UByte*, UByte*> get_object(size_t i);
			std::pair<const UByte*, const UByte*> get_object(size_t i) const;

			std::vector<UByte> get_object_data(size_t i) const;

			std::pair<UByte*, UByte*> get_objects_by_size(size_t size);
			std::pair<const UByte*, const UByte*> get_objects_by_size(size_t size) const;

			std::pair<UByte*, UByte*> get_objects_by_num(size_t size);
			std::pair<const UByte*, const UByte*> get_objects_by_num(size_t size) const;

			std::vector<UByte> get_objects_data_by_size(size_t size) const;

			std::pair<UByte*, UByte*> get_last_object();
			std::pair<const UByte*, const UByte*> get_last_object() const;

			std::vector<UByte> get_last_object_data() const;

			void weak_pop_last();
			void weak_pop_first();

			// All pops are weak
			void pop_last();
			// All pops are weak
			void pop_first();
			// All pops are weak
			void weak_pop_by_size(size_t size);
			// All pops are weak
			void weak_pop_objects(size_t size);

			// All pops are weak
			void pop(size_t i);
			// All pops are weak
			void pop_by_size(size_t size);
			// All pops are weak
			void pop_objects(size_t size);

			// do nothing (because all pops are weak)
			void clear_weak_pop();

			std::pair<UByte*, UByte*> to_bytes();
			std::pair<const UByte*, const UByte*> to_bytes() const;
		};


		enum class SafeReceiveSignal
		{
			SFR_FULL_DATA = 0,
			SFR_WAIT_DATA = 1,
			SFR_NO_DATA = 2,
			SFR_ERROR = 99
		};

		template <class SafeReceiveDataType>
		concept is_safe_receive_data =
			requires (SafeReceiveDataType sfr, const SafeReceiveDataType csfr, SafeReceiveSignal signal, BaseTypes::UByte * b, BaseTypes::UByte * e, size_t i, const NetStatus & status) {

			typename SafeReceiveDataType::AppLevelProtoTemplateType;

			{ sfr.add_objects_and_validate(signal, b, e) } -> std::same_as<SafeReceiveSignal>;

			{ csfr.get_status() } -> std::same_as<NetStatus>;

			{ csfr.get_object_bytes(i) } -> std::same_as<std::pair<const BaseTypes::UByte*, const BaseTypes::UByte*>>;
			{ sfr.get_object_bytes(i) } -> std::same_as<std::pair<BaseTypes::UByte*, BaseTypes::UByte*>>;

			{ csfr.get_objects_bytes_by_size(i) } -> std::same_as<std::pair<const BaseTypes::UByte*, const BaseTypes::UByte*>>;
			{ sfr.get_objects_bytes_by_size(i) } -> std::same_as<std::pair<BaseTypes::UByte*, BaseTypes::UByte*>>;

			{ sfr.pop_objects_bytes_by_size(i) } -> std::same_as<void>;

			{ csfr.get_objects_num() } -> std::same_as<BaseTypes::UInt>;

			{ csfr.get_object(i) } -> std::same_as<typename SafeReceiveDataType::AppLevelProtoTemplateType>;

			{ csfr.to_bytes() } -> std::same_as<std::pair<const BaseTypes::UByte*, const BaseTypes::UByte*>>;
			{ sfr.to_bytes() } -> std::same_as<std::pair<BaseTypes::UByte*, BaseTypes::UByte*>>;

			{ sfr.set_status(status) } -> std::same_as<void>;
			{ sfr.add_status(status) } -> std::same_as<void>;

			{ sfr.get_objects_buffer() } -> std::same_as<ObjectsBuffer&>;
			{ csfr.get_objects_buffer() } -> std::same_as<const ObjectsBuffer&>;

		};


		template <is_proto_template AppLevelProtoTemplate>
		struct SafeReceiveData
		{
			using UByte = BaseTypes::UByte;
			using UInt = BaseTypes::UInt;
			using SeparatorType = std::pair<size_t, size_t>;
			using AppLevelProtoTemplateType = AppLevelProtoTemplate;
			using BytesParseSignal = QVPN::Core::BytesParseSignal;

			NetStatus status{};

			ObjectsBuffer data_{};

			using DataIterator_t = UByte*;
			using ConstDataIterator_t = const UByte*;

		private:

			ProtoTemplateParseResult parse_object(BaseTypes::UByte* begin, BaseTypes::UByte* end) const
			{
				return AppLevelProtoTemplate::bytes_parse(begin, end);
			}
			
			// add full object
			void _add_object(UByte* begin, UByte* end)
			{
				data_.add_object(begin, end);
			}

			// add data to not full object
			void _add_data_to_object(UByte* begin, UByte* end)
			{
				data_.add_data_to_last_object(begin, end);
			}

			SafeReceiveSignal parse_data(BaseTypes::UByte* begin, BaseTypes::UByte* end)
			{
				auto& b = begin;
				auto& e = end;
				while (true)
				{
					auto parse_res = parse_object(b, e);
					switch (parse_res.bp_signal)
					{
					case BytesParseSignal::BP_FULL_OBJECT:
						_add_object(parse_res.begin, parse_res.end);
						return SafeReceiveSignal::SFR_FULL_DATA;
					case BytesParseSignal::BP_NOT_FULL_OBJECT:
						_add_object(parse_res.begin, parse_res.real_end);
						return SafeReceiveSignal::SFR_WAIT_DATA;
					case BytesParseSignal::BP_FULL_OBJECT_AND_TAIL:
						_add_object(parse_res.begin, parse_res.end);
						b = parse_res.end;
						e = parse_res.real_end;
						continue;
					default:
						return SafeReceiveSignal::SFR_ERROR;
					}
				}
			}

			// add data to object and parse with existing data
			SafeReceiveSignal _add_data_and_parse(UByte* begin, UByte* end)
			{
				data_.add_data_to_last_object(begin, end);
				while (true)
				{
					auto [b, e] = data_.get_last_object();
					auto parse_res = parse_object(b, e);
					switch (parse_res.bp_signal)
					{
					case BytesParseSignal::BP_FULL_OBJECT:
						return SafeReceiveSignal::SFR_FULL_DATA;
					case BytesParseSignal::BP_NOT_FULL_OBJECT:
						return SafeReceiveSignal::SFR_WAIT_DATA;
					case BytesParseSignal::BP_FULL_OBJECT_AND_TAIL:
					{
						auto size = std::distance(parse_res.begin, parse_res.end);
						data_.split_last_object(size);
						continue;
					}
					default:
						return SafeReceiveSignal::SFR_ERROR;
					}
				}
			}

		public:

			SafeReceiveSignal add_objects_and_validate(SafeReceiveSignal prev_signal, BaseTypes::UByte* begin, BaseTypes::UByte* end)
			{
				if (prev_signal == SafeReceiveSignal::SFR_WAIT_DATA) // if have not full object from prev calls
				{
					return _add_data_and_parse(begin, end);
				}

				return parse_data(begin, end); // for first call
			}

			NetStatus get_status() const
			{
				return status;
			}

			void set_status(const NetStatus& net_status)
			{
				status.status = net_status.status;
				status.success = net_status.success;
			}

			void add_status(const NetStatus& net_status)
			{
				status.status = net_status.status;
				status.success |= net_status.success;
			}

			std::pair<ConstDataIterator_t, ConstDataIterator_t> get_object_bytes(size_t i) const
			{
				return data_.get_object(i);
			}

			std::pair<DataIterator_t, DataIterator_t> get_object_bytes(size_t i)
			{
				return data_.get_object(i);
			}

			std::pair<DataIterator_t, DataIterator_t> get_objects_bytes_by_size(size_t size = USHRT_MAX)
			{
				return data_.get_objects_by_size(size);

			}

			std::pair<ConstDataIterator_t, ConstDataIterator_t> get_objects_bytes_by_size(size_t size = USHRT_MAX) const
			{
				return data_.get_objects_by_size(size);
			}

			void pop_objects_bytes_by_size(size_t size)
			{
				data_.pop_by_size(size);
			}

			UInt get_objects_num() const
			{
				return data_.get_objects_num();
			}

			AppLevelProtoTemplate get_object(size_t i) const
			{
				auto [b, e] = get_object(i);
				return AppLevelProtoTemplate(b, e);
			}

			ObjectsBuffer& get_objects_buffer()
			{
				return data_;
			}

			const ObjectsBuffer& get_objects_buffer() const
			{
				return data_;
			}

			std::pair<ConstDataIterator_t, ConstDataIterator_t> to_bytes() const
			{
				return data_.to_bytes();
			}

			std::pair<DataIterator_t, DataIterator_t> to_bytes()
			{
				return data_.to_bytes();
			}

		};


		struct LoadResult
		{
			bool status = false;
			std::string_view error;
			std::vector<BaseTypes::UByte> data{};
		};


		template <class SockFilter>
		concept is_socket_filter =
			requires (SockFilter sf, const NetAddr & addr, QVPN::Core::BaseTypes::UShort port, BaseTypes::UByte proto, BaseTypes::UByte net, const SockFilter & csf_ref, const QVPNSocketData & csd_r, const QVPNServerSocketData & cssd_r, bool allow) {

			typename SockFilter::SocketFilter_t;

			SockFilter{ csd_r, allow };
			SockFilter{ cssd_r, allow };

			{ sf.net_ver(net) } -> std::same_as<void>;
			{ sf.ipv4() } -> std::same_as<void>;
			{ sf.ipv6() } -> std::same_as<void>;

			{ sf.src(addr) } -> std::same_as<void>;
			{ sf.dst(addr) } -> std::same_as<void>;
			{ sf.src_port(port) } -> std::same_as<void>;
			{ sf.dst_port(port) } -> std::same_as<void>;
			{ sf.custom_protocol(proto) } -> std::same_as<void>;
			{ sf.tcp() } -> std::same_as<void>;
			{ sf.udp() } -> std::same_as<void>;

			{ sf.allow(allow) } -> std::same_as<void>;

			{ sf.get_filters() } -> std::same_as<typename SockFilter::SocketFilter_t&>;

		};


		template <class SocketImpl, class Addr>
		concept is_socket =
			requires (SocketImpl t, const BaseTypes::UByte * begin, const BaseTypes::UByte * end, const Addr & addr, const BaseTypes::UShort port, int flags, int con_limit,
		const QVPNSocketSettings & sock_settings, BaseTypes::UInt arg, const QVPNSocketData & sock_data) {

			SocketImpl::buffer_size;
			typename SocketImpl::SocketHandle;
			typename SocketImpl::SocketFlags;
			typename SocketImpl::SocketReturnCodes;

			{ t.reconnect(addr, port) } -> std::same_as<NetStatus>;
			{ t.connect(addr, port) } -> std::same_as<NetStatus>;
			{ t.disconnect() } -> std::same_as<NetStatus>;
			{ t.close_socket() } -> std::same_as<void>;
			{ t.disconnect_if_connected() } -> std::same_as<void>;

			{ t.bind(addr, port) } -> std::same_as<NetStatus>;
			{ t.listen(con_limit) } -> std::same_as<NetStatus>;
			{ t. template accept<Addr>() } -> std::same_as<SocketImpl>;

			{ t.send(begin, end, flags) } -> std::same_as<NetStatus>;
			{ t.receive(flags) } -> std::same_as<ReceiveData>;

			{ t.get_local_addr() } -> std::same_as<const Addr&>;
			{ t.get_local_port() } -> std::same_as<BaseTypes::UShort>;

			{ t.get_remote_addr() } -> std::same_as<const Addr&>;
			{ t.get_remote_port() } -> std::same_as<BaseTypes::UShort>;

			{ t.get_transport_protocol() } -> std::same_as<TransportProtocol>;

			{ t.apply_settings(sock_settings) } -> std::same_as<void>;

			{ t.template send_to<Addr>(addr, port, begin, end, flags) } -> std::same_as<NetStatus>;
			{ t.template recv_from<Addr>(flags) } -> std::same_as<ReceiveDataWInfo<Addr>>;

			{ t.template safe_recv<details::DummyAppLevelProtoTemplate>(flags) } -> is_safe_receive_data;

			{ t.is_valid() } -> std::same_as<bool>;
			{ t.get_socket_data() } -> std::same_as<const QVPNSocketData&>;

			{ t.append_socket_to_connection(sock_data, arg, arg) } -> std::same_as<SocketRepairStatus>;

			{ t.get_socket_handle() } -> std::same_as<typename SocketImpl::SocketHandle>;
		};

		template <class SocketImpl, class Addr, class SockFilter>
		concept is_raw_socket =
			requires (SocketImpl t, const BaseTypes::UByte * begin, const BaseTypes::UByte * end, const Addr & addr, const BaseTypes::UShort port, int flags, int con_limit, 
		const QVPNSocketSettings & sock_settings, SockFilter & csf, size_t max_p, size_t p_size, ObjectsBufferView& obv_ref, const ObjectsBufferView& c_obv_ref, ObjectsBuffer& ob_ref, const ObjectsBuffer& c_ob_ref, int num_tries) {

			requires is_socket_filter<SockFilter>;

			SocketImpl::buffer_size;
			typename SocketImpl::SocketFilter;
			typename SocketImpl::SocketHandle;
			typename SocketImpl::SocketFlags;
			typename SocketImpl::SocketReturnCodes;

			{ t.reconnect(addr, port) } -> std::same_as<NetStatus>;
			{ t.connect(addr, port) } -> std::same_as<NetStatus>;
			{ t.disconnect() } -> std::same_as<NetStatus>;
			{ t.close_socket() } -> std::same_as<void>;
			{ t.disconnect_if_connected() } -> std::same_as<void>;

			{ t.bind(addr, port) } -> std::same_as<NetStatus>;
			{ t.listen(con_limit) } -> std::same_as<NetStatus>;
			{ t. template accept<Addr>() } -> std::same_as<SocketImpl>;

			{ t.send_msg(begin, end, flags) } -> std::same_as<NetStatus>;

			{ t.send_mmsg(c_obv_ref, flags) } -> std::same_as<NetStatus>;
			{ t.safe_send_mmsg(obv_ref, flags, num_tries) } -> std::same_as<NetStatus>;

			{ t.send_mmsg(c_ob_ref, flags) } -> std::same_as<NetStatus>;
			{ t.safe_send_mmsg(ob_ref, flags, num_tries) } -> std::same_as<NetStatus>;

			{ t.send(begin, end, flags) } -> std::same_as<NetStatus>;
			{ t.receive(flags) } -> std::same_as<ReceiveData>;

			{ t.recv_msg(flags) } -> std::same_as<ReceiveData>;
			{ t.recv_mmsg(max_p, p_size, flags) } -> std::same_as<ReceiveDataEx>;

			{ t.get_local_addr() } -> std::same_as<const Addr&>;
			{ t.get_local_port() } -> std::same_as<BaseTypes::UShort>;

			{ t.get_remote_addr() } -> std::same_as<const Addr&>;
			{ t.get_remote_port() } -> std::same_as<BaseTypes::UShort>;

			{ t.get_transport_protocol() } -> std::same_as<TransportProtocol>;

			{ t.apply_settings(sock_settings) } -> std::same_as<void>;

			{ t.template send_to<Addr>(addr, port, begin, end, flags) } -> std::same_as<NetStatus>;
			{ t.template recv_from<Addr>(flags) } -> std::same_as<ReceiveDataWInfo<Addr>>;

			{ t.template safe_recv<details::DummyNetLevelProtoTemplate, details::DummyTransportLevelProtoTemplate, details::DummyAppLevelProtoTemplate>(flags) } -> is_safe_receive_data;

			{ t.is_valid() } -> std::same_as<bool>;
			{ t.get_socket_data() } -> std::same_as<const QVPNSocketData&>;

			{ t.get_socket_handle() } -> std::same_as<typename SocketImpl::SocketHandle>;

		};


		template <class FilterEngine, class SocketFilter, class RawSocket, class Addr>
		concept is_filter_engine =
			requires (FilterEngine fe, SocketFilter & sf, RawSocket& rs) {

			requires is_socket_filter<SocketFilter>;
			requires is_raw_socket<RawSocket, Addr, SocketFilter>;

			{ fe.init() } -> std::same_as<bool>;
			{ fe.set_filter(sf, rs) } -> std::same_as<bool>;
			{ fe.delete_filter(rs) } -> std::same_as<bool>;
			{ fe.close() } -> std::same_as<bool>;

		};


		template <class NetRule>
		concept is_net_rule =
			requires (NetRule nr, const NetRule c_nr, const NetAddr& addr) {

				{ nr.create_rule() } -> std::same_as<void>;
				{ nr.delete_rule() } -> std::same_as<void>;

				{ nr.add_data_to_rule(addr) } -> std::same_as<void>;
				{ nr.delete_data_from_rule(addr) } -> std::same_as<void>;

		};


		template <typename SocketFlags>
		concept is_socket_flags =
			requires {

			SocketFlags::SF_MSG_DONTWAIT;
			SocketFlags::SF_MSG_WAITFORONE;
			SocketFlags::SF_MSG_WAITALL;

			SocketFlags::SF_MSG_NOSIGNAL;

			
			static_cast<int>(SocketFlags::SF_MSG_DONTWAIT);
			static_cast<int>(SocketFlags::SF_MSG_WAITFORONE);
			static_cast<int>(SocketFlags::SF_MSG_WAITALL);

			static_cast<int>(SocketFlags::SF_MSG_NOSIGNAL);
			
		};

		// TODO: чего делать с кодами возврата как их сделать платформо независимыми
		template <typename SocketRetCodes>
		concept is_socket_ret_codes =
			requires {

			SocketRetCodes::SC_CONN_RESET;
			SocketRetCodes::SC_BROKEN_SOCKET;

			static_cast<int>(SocketRetCodes::SC_CONN_RESET);
			static_cast<int>(SocketRetCodes::SC_BROKEN_SOCKET);

		};


		template <class NetToolsImpl, class Addr = NetAddr>
		concept is_net_tools =
			requires (NetToolsImpl t, NetProtocol net_proto, TransportProtocol t_proto, BaseTypes::UShort us, BaseTypes::UInt ui, BaseTypes::ULong ul, const QVPNSocketData & csd_r) {

				typename NetToolsImpl::SocketFlags;
				typename NetToolsImpl::SocketReturnCodes;

				requires is_socket_ret_codes<typename NetToolsImpl::SocketReturnCodes>;
				requires is_socket_flags<typename NetToolsImpl::SocketFlags>;
				requires is_addr<Addr>;

				typename NetToolsImpl::Socket;
				typename NetToolsImpl::RawSocket;
				typename NetToolsImpl::SocketFilter;
				typename NetToolsImpl::NetRule;
				typename NetToolsImpl::FilterEngine;

			{ NetToolsImpl::create_socket(net_proto, t_proto) } -> std::same_as<typename NetToolsImpl::Socket>;
			{ NetToolsImpl::create_raw_socket(net_proto, t_proto) } -> std::same_as<typename NetToolsImpl::RawSocket>;
			{ NetToolsImpl::create_socket_filter(csd_r) } -> std::same_as<typename NetToolsImpl::SocketFilter>;
			{ NetToolsImpl::create_net_rule() } -> is_net_rule;

			{ NetToolsImpl::create_filter_engine() } -> is_filter_engine<typename NetToolsImpl::SocketFilter, typename NetToolsImpl::RawSocket, Addr>;

			{ NetToolsImpl::hton(us) } -> std::same_as<BaseTypes::UShort>;
			{ NetToolsImpl::hton(ui) } -> std::same_as<BaseTypes::UInt>;
			{ NetToolsImpl::hton(ul) } -> std::same_as<BaseTypes::ULong>;

			{ NetToolsImpl::ntoh(us) } -> std::same_as<BaseTypes::UShort>;
			{ NetToolsImpl::ntoh(ui) } -> std::same_as<BaseTypes::UInt>;
			{ NetToolsImpl::ntoh(ul) } -> std::same_as<BaseTypes::ULong>;
		};


		template <typename T>
		concept is_net_number = std::integral<T> || std::floating_point<T>;

		template <class PreParserImpl>
		concept is_preparser =
			requires (PreParserImpl pp, BaseTypes::UByte* begin, BaseTypes::UByte* end) {

			typename PreParserImpl::FullPacketType;
			typename PreParserImpl::NoNetPacketType;

			{ pp.pre_parse(begin, end) }; //TODO: Как сюда засунуть шаблонный параметр?
			{ pp.pre_parse_cycled(begin, end) };

		};

		template <class PacketBuilderDataImpl>
		concept PacketBuilderDataLike =
			requires (std::remove_cvref_t<PacketBuilderDataImpl> p, const std::remove_cvref_t<PacketBuilderDataImpl> cp, BaseTypes::UByte id, BaseTypes::UShort offset, BaseTypes::UShort orig_size) {

				{ cp.get_packet_id() } -> std::same_as<BaseTypes::UByte>;
				{ cp.get_offset() } -> std::same_as<BaseTypes::UShort>;
				{ cp.get_original_size() } -> std::same_as<BaseTypes::UShort>;

				
				{ p.set_packet_id(id) } -> std::same_as<void>;
				{ p.set_offset(offset) } -> std::same_as<void>;
				{ p.set_original_size(orig_size) } -> std::same_as<void>;

				{ p.add_offset(offset) } -> std::same_as<void>;
				{ p.add_original_size(orig_size) } -> std::same_as<void>;

				{ p.increase_offset_and_size(offset) } -> std::same_as<void>;
				
		};

		template <class AdapterDriverImpl>
			requires is_adapter_driver<AdapterDriverImpl>
		class AdapterDriver final : public AdapterDriverImpl
		{


		};


		template <class NetDriverImpl>
			requires is_net_driver<NetDriverImpl>
		class NetDriver final : public NetDriverImpl
		{

		};



		template <class FilterImpl>
			requires is_filter<FilterImpl>
		class TrafficFilter_ final : public FilterImpl
		{

		};


		class QVPNWhitelistElement
		{
		public:
			static constexpr int default_priority = 1;

		private:
			std::string host_;
			int priority_;

		public:
			QVPNWhitelistElement();
			QVPNWhitelistElement(std::string_view host, int priority = QVPNWhitelistElement::default_priority);

			void set_host(std::string_view host);
			void set_priority(int priority);

			std::string_view get_host() const;
			int get_priority() const;
		};


		class QVPNWhitelistElementView
		{
		private:
			std::string_view host_;
			int priority_;

		public:
			QVPNWhitelistElementView(const QVPNWhitelistElement& elem);

			std::string_view get_host() const;
			int get_priority() const;
		};


		template <class WhitelistStrategyImpl, class ... Args>
		concept is_whitelist_strategy =
			requires (WhitelistStrategyImpl t, const Args&& ... args) {

				{ WhitelistStrategyImpl() };
				{ t.get_host_by_params(args...) } -> std::same_as<QVPNWhitelistElementView>;

		};

		template <class WhitelistImpl, class WhitelistStrategy, class ... Args>
		concept is_whitelist =
			requires (WhitelistImpl t, size_t i, WhitelistStrategy & strategy, const Args&& ... args) {

				{ t.get_random_host() } -> std::same_as<std::string_view>;
				{ t.get_host(i) } -> std::same_as<std::string_view>;
				{ t.get_size() } -> std::same_as<size_t>;
				{ t.get_by_strategy(strategy, args...) } -> std::same_as<std::string_view>;
		};


		template <class Data>
		concept is_whitelist_data = std::convertible_to<Data, std::string_view> || std::convertible_to<Data, std::string>;

		class QVPNWhitelistDefaultStrategy
		{
		public:

			using StrategyFilter = IPv4Address;

		private:
			std::unordered_map<StrategyFilter, QVPNWhitelistElement> map_;

		public:
			QVPNWhitelistDefaultStrategy();

			QVPNWhitelistElementView get_host_by_params(const StrategyFilter& param);
		};

		class QVPNWhitelist
		{
		private:
			std::vector<QVPNWhitelistElement> whitelist_;

		public:
			QVPNWhitelist();
			QVPNWhitelist(std::string_view path);

			void parse_whitelist(std::string_view path);

			std::string_view get_random_host() const;
			std::string_view get_host(size_t i) const;
			size_t get_size() const;

			template <class Strategy, class ... Args>
				requires is_whitelist_strategy<Strategy, Args...>
			std::string_view get_by_strategy(Strategy& strategy, const Args&& ... args) const
			{
				auto elem = strategy.get_host_by_params(std::forward<const Args>(args)...);
				return elem.get_host();
			}
		};


		enum TCPFlags : BaseTypes::UShort
		{
			FIN = 0x01,
			SYN = 0x02,
			RST = 0x04,
			PSH = 0x08,
			ACK = 0x10,
			URG = 0x20,
			ECE = 0x40,
			CWR = 0x80,
			NS = 0x100,

			// helpers
			SYN_ACK = 0x12,
		};

		enum TCPOptions : BaseTypes::UByte
		{
			// --- Специальные опции (1 байт, без Length) ---
			TCP_EOL = 0,   // End of Option List
			TCP_NOP = 1,   // No-Operation

			// --- Стандартные опции ---
			TCP_MSS = 2,   // Maximum Segment Size
			TCP_WS = 3,   // Window Scale
			TCP_SACK_PERM = 4,   // SACK-Permitted
			TCP_SACK = 5,   // Selective ACK
			TCP_ECHO = 6,   // Echo (устарело)
			TCP_ECHO_REPLY = 7,   // Echo Reply (устарело)
			TCP_TS = 8,   // Timestamps

			// --- Экспериментальные / устаревшие ---
			TCP_POC_PERM = 9,   // Partial Order Connection Permitted
			TCP_POC_PROFILE = 10,  // Partial Order Service Profile
			TCP_CC = 11,  // Connection Count (устарело)
			TCP_CC_NEW = 12,  // CC.NEW (устарело)
			TCP_CC_ECHO = 13,  // CC.ECHO (устарело)
			TCP_ALTCHK_REQ = 14,  // Alternate Checksum Request (устарело)
			TCP_ALTCHK_DATA = 15,  // Alternate Checksum Data (устарело)
			TCP_SKEETER = 16,  // Skeeter (устарело)
			TCP_BUBBA = 17,  // Bubba (устарело)
			TCP_TRAILER_CK = 18,  // Trailer Checksum (устарело)

			// --- Аутентификация ---
			TCP_MD5SIG = 19,  // MD5 Signature (RFC 2385)
			TCP_SCPS = 20,  // SCPS Capabilities
			TCP_SNA = 21,  // Selective Negative ACKs
			TCP_RECB = 22,  // Record Boundaries
			TCP_CORRUPT = 23,  // Corruption Experienced
			TCP_SNAP = 24,  // SNAP
			TCP_COMP_FILTER = 25,  // TCP Compression Filter

			// --- Современные расширения ---
			TCP_QS = 26,  // Quick-Start Response (RFC 4782)
			TCP_USER_TIMEOUT = 27,  // User Timeout Option (RFC 5482)
			TCP_AO = 28,  // TCP Authentication Option (RFC 5925)
			TCP_MPTCP = 29,  // Multipath TCP (RFC 8684)
			// Kind 30 — зарезервирован
			TCP_TFO = 34,  // TCP Fast Open (RFC 7413)
		};

		class TcpFlagsObject
		{
		public:
			using UByte = BaseTypes::UByte;
			using UShort = BaseTypes::UShort;

		private:
			UShort flags_ = 0;

		public:

			TcpFlagsObject(TCPFlags flags);
			TcpFlagsObject(UShort flags);
			TcpFlagsObject(UByte ns, UByte cwr, UByte ecn, UByte urg, UByte ack, UByte psh, UByte rst, UByte syn, UByte fin);

			UByte get_ns() const;
			UByte get_cwr() const;
			UByte get_ecn() const;
			UByte get_urg() const;
			UByte get_ack() const;
			UByte get_psh() const;
			UByte get_rst() const;
			UByte get_syn() const;
			UByte get_fin() const;

			UByte get_without_ns() const;

			// to short, from short
			operator UShort() const;
			UByte operator[](size_t i) const;
		};

		template<QVPNPlatform Platform>
		class QVPNCmdColor
		{

		};

		template<>
		class QVPNCmdColor<QVPNPlatform::WINDOWS> : std::string_view
		{
		public:

			constexpr QVPNCmdColor(std::string_view v)
				: std::string_view(v) {}

			constexpr QVPNCmdColor(const char* v)
				: std::string_view(v) {}

		};

		template<>
		class QVPNCmdColor<QVPNPlatform::LINUX> : std::string_view
		{
		public:

			constexpr QVPNCmdColor(std::string_view v)
				: std::string_view(v) {}

			constexpr QVPNCmdColor(const char* v)
				: std::string_view(v) {}
		};

		using WinColor = QVPNCmdColor<QVPNPlatform::WINDOWS>;
		using LinuxColor = QVPNCmdColor<QVPNPlatform::LINUX>;


		struct CmdColorizer
		{
			constexpr static std::string_view HEADER = "\033[95m";
			constexpr static std::string_view OKBLUE = "\033[94m";
			constexpr static std::string_view OKCYAN = "\033[96m";
			constexpr static std::string_view OKGREEN = "\033[92m";
			constexpr static std::string_view WARNING = "\033[93m";
			constexpr static std::string_view FAIL = "\033[91m";
			constexpr static std::string_view ENDC = "\033[0m";
			constexpr static std::string_view BOLD = "\033[1m";
			constexpr static std::string_view UNDERLINE = "\033[4m";
			constexpr static std::string_view DEFAULT = "\033[0m";
		};


		template <QVPNPlatform Platform>
		class QVPNColorizer
		{

		};

		template<>
		class QVPNColorizer<QVPNPlatform::WINDOWS>
		{
			constexpr static WinColor HEADER = "\033[95m";
			constexpr static WinColor OKBLUE = "\033[94m";
			constexpr static WinColor OKCYAN = "\033[96m";
			constexpr static WinColor OKGREEN = "\033[92m";
			constexpr static WinColor WARNING = "\033[93m";
			constexpr static WinColor FAIL = "\033[91m";
			constexpr static WinColor ENDC = "\033[0m";
			constexpr static WinColor BOLD = "\033[1m";
			constexpr static WinColor UNDERLINE = "\033[4m";
			constexpr static WinColor DEFAULT = "\033[0m";
		};

		template<>
		class QVPNColorizer<QVPNPlatform::LINUX>
		{
			constexpr static LinuxColor HEADER = "\033[95m";
			constexpr static LinuxColor OKBLUE = "\033[94m";
			constexpr static LinuxColor OKCYAN = "\033[96m";
			constexpr static LinuxColor OKGREEN = "\033[92m";
			constexpr static LinuxColor WARNING = "\033[93m";
			constexpr static LinuxColor FAIL = "\033[91m";
			constexpr static LinuxColor ENDC = "\033[0m";
			constexpr static LinuxColor BOLD = "\033[1m";
			constexpr static LinuxColor UNDERLINE = "\033[4m";
			constexpr static LinuxColor DEFAULT = "\033[0m";
		};


		class VerbosedNetAddr : public NetAddr
		{
		private:
			std::string verbose_{};
			std::string_view color_{};

		public:

			VerbosedNetAddr() : NetAddr() {}

			VerbosedNetAddr(const NetAddr& addr, std::string_view verbose, std::string_view cmd_color)
				: NetAddr(addr), verbose_(verbose), color_(cmd_color) {}

			std::string_view get_verbose() const
			{
				return verbose_;
			}

			std::string_view get_color() const
			{
				return color_;
			}

		};


		enum QVPN_Crypto : BaseTypes::UShort
		{
			NO_CRYPTO = 0,

		};


		class QVPNVerboser
		{
		private:

			using UByte = BaseTypes::UByte;

			static inline std::unordered_map<NetProtocol, std::string> net_verbose_ = { { NetProtocol::IPv4, "IPv4"}, { NetProtocol::IPv6, "IPv6"} };
			static inline std::unordered_map<TransportProtocol, std::string> transport_verbose_ = { { TransportProtocol::TCP, "TCP"}, { TransportProtocol::UDP, "UDP"} };
			static inline std::array<std::string_view, 9> tcp_flags_ = { "FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "NS" };
			static inline std::array<std::string_view, 3> ipv4_flags_ = { "RESERVED", "DF", "MF" };
			static inline std::array<std::string_view, 5> client_work_modes_ = { "VPN Client", "Proxy client", "Anti DPI + server", "Anti DPI", "DPI Terror" };
			static inline std::array<std::string_view, 4> server_work_modes_ = { "VPN Server", "Server Proxy Node", "Anti DPI Server", "DPI Terror Server" };
			static inline std::array<std::string_view, 1> crypto_modes_ = { "No crypto" };

			static inline std::unordered_map<UByte, std::string> tcp_options_ = {
				// --- Специальные (1 байт) ---
				{0,  "End of Option List"},
				{1,  "No-Operation"},

				// --- Стандартные ---
				{2,  "Maximum Segment Size"},
				{3,  "Window Scale"},
				{4,  "SACK-Permitted"},
				{5,  "Selective ACK"},
				{8,  "Timestamps"},

				// --- Устаревшие / исторические ---
				{6,  "Echo (устарело, RFC 1072)"},
				{7,  "Echo Reply (RFC 1072)"},
				{11, "Connection Count (RFC 1644)"},
				{12, "CC.NEW (RFC 1644)"},
				{13, "CC.ECHO (RFC 1644)"},
				{14, "Alternate Checksum Request (RFC 1146)"},
				{15, "Alternate Checksum Data (RFC 1146)"},
				{16, "Skeeter"},
				{17, "Bubba"},
				{18, "Trailer Checksum"},

				// --- Аутентификация ---
				{19, "MD5 Signature"},
				{28, "TCP Authentication Option"},

				// --- Экспериментальные ---
				{9,  "Partial Order Connection Permitted (RFC 1693)"},
				{10, "Partial Order Service Profile (RFC 1693)"},
				{20, "SCPS Capabilities"},
				{21, "Selective Negative ACKs"},
				{22, "Record Boundaries"},
				{23, "Corruption Experienced"},
				{24, "SNAP"},
				{25, "TCP Compression Filter"},

				// --- Современные ---
				{26, "Quick-Start Response"},
				{27, "User Timeout Option"},
				{29, "Multipath TCP"},
				{34, "TCP Fast Open"},

				// --- Экспериментальные коды (RFC 4727 / RFC 6994) ---
				{253, "Experimental (RFC 4727)"},
				{254, "Experimental (RFC 4727)"},
			};

			static inline std::unordered_map<NetAddr, VerbosedNetAddr, NetAddrHasher> verb_addrs_ = {};


		public:

			static std::string_view net_verbose(NetProtocol net);
			static void register_net_verbose(NetProtocol net, std::string_view verbose);

			static std::string_view transport_verbose(TransportProtocol transport);
			static void register_transport_verbose(TransportProtocol transport, std::string_view verbose);

			static std::string tcp_flags(TcpFlagsObject flags);
			static std::string ipv4_flags(UByte flags);

			static std::string_view tcp_option(UByte option);
			static void register_tcp_option(TCPOptions option, std::string_view verbose);

			static void register_addr_verbose(const NetAddr& addr, std::string_view verbose, std::string_view cmd_color = CmdColorizer::OKBLUE);
			static std::string addr_verbose(const NetAddr& addr);

			static std::string_view client_mode_verbose(QVPNClientWorkMode mode);
			static std::string_view server_mode_verbose(QVPNServerWorkMode mode);
			static std::string work_mode_verbose(BaseTypes::UInt mode);

			static std::string_view crypto_mode_verbose(QVPN_Crypto crypto);

		};


	}

}

// for server driver
namespace std
{
	template<>
	struct hash<QVPN::Core::QVPNSocketData> {

		size_t operator()(const QVPN::Core::QVPNSocketData& data) const {
			return hash<std::string>()(data.to_string());
		}

	};

	template<>
	struct hash<QVPN::Core::QVPNServerSocketData> {

		size_t operator()(const QVPN::Core::QVPNServerSocketData& data) const {
			return hash<std::string>()(data.to_string());
		}

	};

}