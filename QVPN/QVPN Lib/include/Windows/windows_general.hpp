#pragma once
#include <qvpn_lib.hpp>
#include <qvpn_tools.hpp>

namespace QVPN {

	namespace Core {

		namespace Tools {

			using namespace QVPN::Core;

			// windows spec
			template<LoggerVerboseLevel Verbose>
			class QVPNLogger<QVPNPlatform::WINDOWS, Verbose>
			{
				using sys_clock = std::chrono::system_clock;
				struct WinColors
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

				std::string prefix_{};
				LoggerVerboseLevel verbose_ = Verbose;

			public:

				QVPNLogger()
				{
					std::ios_base::sync_with_stdio(false);
				}

				void set_prefix(std::string_view prefix)
				{
					prefix_ = std::format("<{}>", prefix);
				}

				void clear_prefix()
				{
					prefix_.clear();
				}

				template <class ... Args>
				void info(std::string_view str, Args&& ... args)
				{
					LoggerVerboseLevel l = static_cast<LoggerVerboseLevel>(verbose_ & LoggerVerboseLevel::INFO);
					if (l != LoggerVerboseLevel::INFO)
						return;

					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::ENDC << WinColors::BOLD << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (INFO) " << prefix_ << " " << data << WinColors::ENDC << std::endl;
				}

				template <class ... Args>
				void important_info(std::string_view str, Args&& ... args)
				{
					LoggerVerboseLevel l = static_cast<LoggerVerboseLevel>(verbose_ & LoggerVerboseLevel::INFO);
					if (l != LoggerVerboseLevel::INFO)
						return;

					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::ENDC << WinColors::BOLD << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (INFO) " << prefix_ << " " << data << WinColors::ENDC << std::endl;
				}

				template <class ... Args>
				void success(std::string_view str, Args&& ... args)
				{
					LoggerVerboseLevel l = static_cast<LoggerVerboseLevel>(verbose_ & LoggerVerboseLevel::IMPORTANT);
					if (l != LoggerVerboseLevel::IMPORTANT)
						return;

					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::OKGREEN << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (SUCCESS) " << prefix_ << " " << data << WinColors::ENDC << std::endl;
				}

				template <class ... Args>
				void important_success(std::string_view str, Args&& ... args)
				{
					LoggerVerboseLevel l = static_cast<LoggerVerboseLevel>(verbose_ & LoggerVerboseLevel::IMPORTANT);
					if (l != LoggerVerboseLevel::IMPORTANT)
						return;

					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::OKGREEN << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (SUCCESS) " << prefix_ << " " << data << WinColors::ENDC << std::endl;
				}

				template <class ... Args>
				void fail(std::string_view str, Args&& ... args)
				{
					LoggerVerboseLevel l = static_cast<LoggerVerboseLevel>(verbose_ & LoggerVerboseLevel::IMPORTANT);
					if (l != LoggerVerboseLevel::IMPORTANT)
						return;

					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::FAIL << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (FAIL) " << prefix_ << " " << data << WinColors::ENDC << std::endl;
				}

				template <class ... Args>
				void important_fail(std::string_view str, Args&& ... args)
				{
					LoggerVerboseLevel l = static_cast<LoggerVerboseLevel>(verbose_ & LoggerVerboseLevel::IMPORTANT);
					if (l != LoggerVerboseLevel::IMPORTANT)
						return;

					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::FAIL << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (FAIL) " << prefix_ << " " << data << WinColors::ENDC << std::endl;
				}

				template <class ... Args>
				void warning(std::string_view str, Args&& ... args)
				{
					LoggerVerboseLevel l = static_cast<LoggerVerboseLevel>(verbose_ & LoggerVerboseLevel::WARNING);
					if (l != LoggerVerboseLevel::WARNING)
						return;

					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::WARNING << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (WARNING) " << prefix_ << " " << data << WinColors::ENDC << std::endl;
				}

				template <class ... Args>
				void important_warning(std::string_view str, Args&& ... args)
				{
					LoggerVerboseLevel l = static_cast<LoggerVerboseLevel>(verbose_ & LoggerVerboseLevel::WARNING);
					if (l != LoggerVerboseLevel::WARNING)
						return;

					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::WARNING << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (WARNING) " << prefix_ << " " << data << WinColors::ENDC << std::endl;
				}

				template <class ... Args>
				void simple_print(std::string_view str, Args&& ... args)
				{
					LoggerVerboseLevel l = static_cast<LoggerVerboseLevel>(verbose_ & LoggerVerboseLevel::INFO);
					if (l != LoggerVerboseLevel::INFO)
						return;

					std::cout << WinColors::BOLD << str << WinColors::ENDC << std::endl;
				}

				template <class ... Args>
				void important_print(std::string_view str, Args&& ... args)
				{
					LoggerVerboseLevel l = static_cast<LoggerVerboseLevel>(verbose_ & LoggerVerboseLevel::INFO);
					if (l != LoggerVerboseLevel::INFO)
						return;

					std::cout << WinColors::BOLD << str << WinColors::ENDC << std::endl;
				}
			};


			// Silence spec
			// linux spec
			template<>
			class QVPNLogger<QVPNPlatform::WINDOWS, LoggerVerboseLevel::SILENCE>
			{


			public:

				QVPNLogger()
				{
					
				}

				void set_prefix(std::string_view prefix)
				{
					
				}

				void clear_prefix()
				{
					
				}

				template <class ... Args>
				void info(std::string_view str, Args&& ... args)
				{

				}

				template <class ... Args>
				void important_info(std::string_view str, Args&& ... args)
				{

				}

				template <class ... Args>
				void success(std::string_view str, Args&& ... args)
				{

				}

				template <class ... Args>
				void important_success(std::string_view str, Args&& ... args)
				{

				}

				template <class ... Args>
				void fail(std::string_view str, Args&& ... args)
				{

				}

				template <class ... Args>
				void important_fail(std::string_view str, Args&& ... args)
				{

				}

				template <class ... Args>
				void warning(std::string_view str, Args&& ... args)
				{

				}

				template <class ... Args>
				void important_warning(std::string_view str, Args&& ... args)
				{

				}

				template <class ... Args>
				void simple_print(std::string_view str, Args&& ... args)
				{

				}

				template <class ... Args>
				void important_print(std::string_view str, Args&& ... args)
				{

				}
			};


			// All spec
			// Windows spec
			template<>
			class QVPNLogger<QVPNPlatform::WINDOWS, LoggerVerboseLevel::ALL>
			{
				using sys_clock = std::chrono::system_clock;
				struct WinColors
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

				std::string prefix_{};
				LoggerVerboseLevel verbose_ = LoggerVerboseLevel::ALL;

			public:

				QVPNLogger()
				{
					std::ios_base::sync_with_stdio(false);
				}

				void set_prefix(std::string_view prefix)
				{
					prefix_ = std::format("<{}>", prefix);
				}

				void clear_prefix()
				{
					prefix_.clear();
				}

				template <class ... Args>
				void info(std::string_view str, Args&& ... args)
				{
					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::ENDC << WinColors::BOLD << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (INFO) " << prefix_ << " " << data << WinColors::DEFAULT << std::endl;
				}

				template <class ... Args>
				void important_info(std::string_view str, Args&& ... args)
				{
					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::ENDC << WinColors::BOLD << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (INFO) " << prefix_ << " " << data << WinColors::DEFAULT << std::endl;
				}

				template <class ... Args>
				void success(std::string_view str, Args&& ... args)
				{
					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::OKGREEN << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (SUCCESS) " << prefix_ << " " << data << WinColors::DEFAULT << std::endl;
				}

				template <class ... Args>
				void important_success(std::string_view str, Args&& ... args)
				{
					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::OKGREEN << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (SUCCESS) " << prefix_ << " " << data << WinColors::DEFAULT << std::endl;
				}

				template <class ... Args>
				void fail(std::string_view str, Args&& ... args)
				{
					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::FAIL << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (FAIL) " << prefix_ << " " << data << WinColors::DEFAULT << std::endl;
				}

				template <class ... Args>
				void important_fail(std::string_view str, Args&& ... args)
				{
					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::FAIL << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (FAIL) " << prefix_ << " " << data << WinColors::DEFAULT << std::endl;
				}

				template <class ... Args>
				void warning(std::string_view str, Args&& ... args)
				{
					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::WARNING << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (WARNING) " << prefix_ << " " << data << WinColors::DEFAULT << std::endl;
				}

				template <class ... Args>
				void important_warning(std::string_view str, Args&& ... args)
				{
					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::WARNING << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (WARNING) " << prefix_ << " " << data << WinColors::DEFAULT << std::endl;
				}

				template <class ... Args>
				void simple_print(std::string_view str, Args&& ... args)
				{
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::BOLD << data << WinColors::ENDC << std::endl;
				}

				template <class ... Args>
				void important_print(std::string_view str, Args&& ... args)
				{
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::BOLD << data << WinColors::ENDC << std::endl;
				}
			};

			// important
			// Windows spec
			template <>
			class QVPNLogger<QVPNPlatform::WINDOWS, LoggerVerboseLevel::IMPORTANT>
			{
				using sys_clock = std::chrono::system_clock;
				struct WinColors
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

				std::string prefix_{};

			public:

				QVPNLogger()
				{
					std::ios_base::sync_with_stdio(false);
				}

				void set_prefix(std::string_view prefix)
				{
					prefix_ = std::format("<{}>", prefix);
				}

				void clear_prefix()
				{
					prefix_.clear();
				}

				template <class ... Args>
				void info(std::string_view str, Args&& ... args)
				{

				}

				template <class ... Args>
				void important_info(std::string_view str, Args&& ... args)
				{
					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::ENDC << WinColors::BOLD << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (INFO) " << prefix_ << " " << data << WinColors::DEFAULT << std::endl;
				}


				template <class ... Args>
				void success(std::string_view str, Args&& ... args)
				{

				}

				template <class ... Args>
				void important_success(std::string_view str, Args&& ... args)
				{
					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::OKGREEN << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (SUCCESS) " << prefix_ << " " << data << WinColors::ENDC << std::endl;
				}

				template <class ... Args>
				void fail(std::string_view str, Args&& ... args)
				{

				}

				template <class ... Args>
				void important_fail(std::string_view str, Args&& ... args)
				{
					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::FAIL << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (SUCCESS) " << prefix_ << " " << data << WinColors::ENDC << std::endl;
				}

				template <class ... Args>
				void warning(std::string_view str, Args&& ... args)
				{

				}

				template <class ... Args>
				void important_warning(std::string_view str, Args&& ... args)
				{
					auto now = sys_clock::now();
					auto time = sys_clock::to_time_t(now);
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::WARNING << "[" << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "] (SUCCESS) " << prefix_ << " " << data << WinColors::ENDC << std::endl;
				}

				template <class ... Args>
				void simple_print(std::string_view str, Args&& ... args)
				{

				}

				template <class ... Args>
				void important_print(std::string_view str, Args&& ... args)
				{
					auto data = std::vformat(str, std::make_format_args(args...));
					std::cout << WinColors::BOLD << data << WinColors::ENDC << std::endl;
				}

			};

		}

	}

}