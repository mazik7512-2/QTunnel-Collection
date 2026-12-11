#include <qvpn_lib.hpp>
#include <string>
#include <vector>
#include <cstring>
#include <nftables/libnftables.h>


namespace QVPN {

	namespace NetTools {

		template <QVPN::Core::TransportProtocol TransportProto>
		class RawSocketStabilityRule
		{
		public:

			void create_rule()
			{

			}

			void delete_rule()
			{

			}

			template <class ... Args>
			void add_data_to_rule(Args&& ... args)
			{

			}

			template <class ... Args>
			void delete_data_from_rule(Args&& ... args)
			{

			}

		};


		template<>
		class RawSocketStabilityRule<QVPN::Core::TransportProtocol::TCP>
		{
			struct nft_ctx* ctx_ = nullptr;
			// Универсальный исполнитель команд nftables
			bool run_cmd(const std::string& cmd) {
				int ret = nft_run_cmd_from_buffer(ctx_, cmd.c_str());
				if (ret < 0) {
					const char* err = nft_ctx_get_error_buffer(ctx_);
					if (err) {
						std::cerr << "nftables error: " << err << std::endl;
					}
					return false;
				}
				return true;
			}

		public:

			RawSocketStabilityRule()
			{
				ctx_ = nft_ctx_new(0);
				if (!ctx_) {
					throw std::runtime_error("Failed to allocate nftables context");
				}
			}

			~RawSocketStabilityRule() {
				if (ctx_) nft_ctx_free(ctx_);
			}

			RawSocketStabilityRule(const RawSocketStabilityRule&) = delete;
			RawSocketStabilityRule& operator=(const RawSocketStabilityRule&) = delete;

			void create_rule() 
			{
				const std::string table = "RawSocket_RST_Drop"; 
				const std::string chain = "output";
				const std::string set_v4 = "ipv4_set";
				const std::string set_v6 = "ipv6_set";


				if (!run_cmd("add table inet " + table)) return;

				std::string chain_cmd = "add chain inet " + table + " " + chain + " { type filter hook output priority raw; policy accept; }";
				if (!run_cmd(chain_cmd)) return;

				if (!run_cmd("add set inet " + table + " " + set_v4 + " { type ipv4_addr; }"))
					return;
				if (!run_cmd("add set inet " + table + " " + set_v6 + " { type ipv6_addr; }"))
					return;

				std::string rule_v4 = "add rule inet " + table + " " + chain + " ip saddr @" + set_v4 + " tcp flags & rst == rst" + " ct state invalid" + " counter drop";
				if (!run_cmd(rule_v4)) return;

				std::string rule_v6 = "add rule inet " + table + " " + chain + " ip6 saddr @" + set_v6 + " tcp flags & rst == rst" + " ct state invalid" + " counter drop";
				run_cmd(rule_v6);
			}

			void delete_rule() 
			{
				const std::string table = "RawSocket_RST_Drop";
				run_cmd("delete table inet " + table);
			}
			
			void add_data_to_rule(const QVPN::Core::NetAddr& ip) 
			{
				const std::string table = "RawSocket_RST_Drop"; 
				const std::string set_v4 = "ipv4_set"; 
				const std::string set_v6 = "ipv6_set";
				bool is_v6 = ip.get_addr_family() == QVPN::Core::IPv4 ? false : true;
				const std::string& set_name = is_v6 ? set_v6 : set_v4;
				std::string cmd = "add element inet " + table + " " + set_name + " { " + ip.to_string() + " }";
				run_cmd(cmd);
			}

			void delete_data_from_rule(const QVPN::Core::NetAddr& ip)
			{
				const std::string& table = "RawSocket_RST_Drop"; 
				const std::string& set_v4 = "ipv4_set"; 
				const std::string& set_v6 = "ipv6_set";
				bool is_v6 = ip.get_addr_family() == QVPN::Core::IPv4 ? false : true;
				const std::string& set_name = is_v6 ? set_v6 : set_v4;
				std::string cmd = "delete element inet " + table + " " + set_name + " { " + ip.to_string() + " }";
				run_cmd(cmd);
			}
			
		};

	}

}