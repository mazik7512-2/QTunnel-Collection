cmake_minimum_required(VERSION 4.1)  # Минимальная версия проекта

# C++
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)


# Project
set(PROJECT_NAME "QVPN Collection")
project(${PROJECT_NAME}   
	VERSION 0.1
	DESCRIPTION "QVPN Project"
	LANGUAGES CXX C
)

# Build options

option(QVPN_BUILD_TEST "Build QVPN tests" OFF)

option(QVPN_BUILD_CLIENT "Build QVPN client app only" OFF)
option(QVPN_BUILD_SERVER "Build QVPN server app only" OFF)
option(QVPN_BUILD_LIB "Build QVPN library only" OFF)
option(QVPN_BUILD_ALL "Build QVPN (client and server) apps and lib" ON)
option(QVPN_BUILD_TEST_ENVIROMENT "Build dummmy client and server" ON)
option(QVPN_BUILD_BPF_FILTER "Build eBPF filter for server (or use precompiled)" OFF)


# Settings

set(CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/include")



# CMake dirs
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib/${CMAKE_SYSTEM_NAME}) 
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib/${CMAKE_SYSTEM_NAME})
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE ${CMAKE_BINARY_DIR}/bin/${CMAKE_SYSTEM_NAME})
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_DEBUG ${CMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE})


# QVPN Names
set(QVPN_LIBRARY "QVPN Lib")
set(QVPN_SERVER_APP "QVPN Server App")
set(QVPN_CLIENT_APP "QVPN Client App")
set(QVPN_SOCKET_FILTER "QVPN Socket Filter")

set(QVPN_TEST_USER_SERVER_LINUX "QVPN User Server App Linux")
set(QVPN_TEST_USER_CLIENT_WINDOWS "QVPN User Client App Windows")
set(QVPN_TEST_USER_CLIENT_LINUX "QVPN User Client App Linux")

set(QVPN_LIBRARY_NAME "QVPN_Lib")
set(QVPN_SERVER_APP_NAME "QVPN_Server_App")
set(QVPN_CLIENT_APP_NAME "QVPN_Client_App")
set(QVPN_SOCKET_FILTER_NAME "QVPN_Socket_Filter")

set(QVPN_TEST_USER_SERVER_LINUX_NAME "QVPN_Test_Server_User_Linux")
set(QVPN_TEST_USER_CLIENT_WINDOWS_NAME "QVPN_Test_Client_User_Windows")
set(QVPN_TEST_USER_CLIENT_LINUX_NAME "QVPN_Test_Client_User_Linux")

# QVPN Data
set(QVPN_LIBRARY_PATH "QVPN/${QVPN_LIBRARY}")
set(QVPN_SERVER_APP_PATH "QVPN/${QVPN_SERVER_APP}")
set(QVPN_CLIENT_APP_PATH "QVPN/${QVPN_CLIENT_APP}")
set(QVPN_SOCKET_FILTER_PATH "QVPN/${QVPN_SOCKET_FILTER}")

set(QVPN_TEST_USER_SERVER_LINUX_APP_PATH "QVPN/${QVPN_TEST_USER_SERVER_LINUX}")
set(QVPN_TEST_USER_CLIENT_WINDOWS_APP_PATH "QVPN/${QVPN_TEST_USER_CLIENT_WINDOWS}")
set(QVPN_TEST_USER_CLIENT_LINUX_APP_PATH "QVPN/${QVPN_TEST_USER_CLIENT_LINUX}")

# Includes
set(PROJ_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/QVPN/${QVPN_LIBRARY}/include")
include_directories(${PROJ_INCLUDE})

# OS Includes
set(OS_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/QVPN/${QVPN_LIBRARY}/include/${CMAKE_SYSTEM_NAME}")
include_directories(${OS_INCLUDE})


# Project Dirs
add_subdirectory("${QVPN_LIBRARY_PATH}")
add_subdirectory("${QVPN_SERVER_APP_PATH}")
add_subdirectory("${QVPN_CLIENT_APP_PATH}")

#Lib files
file(GLOB _lib_src "${QVPN_LIBRARY_PATH}/src/*.cpp")
file(GLOB _lib_incl "${QVPN_LIBRARY_PATH}/include/*.hpp")


# OS files
file(GLOB os_lib_src "${QVPN_LIBRARY_PATH}/src/${CMAKE_SYSTEM_NAME}/*.cpp")
file(GLOB os_lib_incl "${QVPN_LIBRARY_PATH}/include/${CMAKE_SYSTEM_NAME}/*.hpp")


# Concat default lib files + os files
set(lib_src "${_lib_src};${os_lib_src}")
set(lib_incl "${_lib_incl};${os_lib_incl}")

# Определяем целевую директорию вывода 
set(TARGET_DIRECTORY "${CMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE}")

# External libs

# Ручное подключение Npcap

set(NPCAP_PATH "${CMAKE_CURRENT_SOURCE_DIR}/include/npcap") # ваш путь
add_definitions(-DNPCAP=ON)
include_directories(${NPCAP_PATH}/Include)
link_directories(${NPCAP_PATH}/Lib/x64)

include(ExternalProject)
include(FetchContent)

# Arg parse подключение
FetchContent_Declare(
    argparse
    GIT_REPOSITORY https://github.com/p-ranav/argparse.git
)
FetchContent_MakeAvailable(argparse)


if(${CMAKE_SYSTEM_NAME} STREQUAL "Windows")

	# Подключение WinTun
	set(WINTUN_PATH "${CMAKE_CURRENT_SOURCE_DIR}/include/wintun")
	include_directories(${WINTUN_PATH}/include)
	link_directories(${WINTUN_PATH}/bin/amd64)


	# Подключение WinDivert
	set(WINDIVERT_PATH "${CMAKE_CURRENT_SOURCE_DIR}/include/windivert")
	include_directories(${WINDIVERT_PATH}/include)
	link_directories(${WINDIVERT_PATH}/x64)

	#find_package(PCAP REQUIRED)  # не работает
	#include(FINDPCAP.cmake)  # аналогично

	set(WINTUN_DLL_PATH "${CMAKE_CURRENT_SOURCE_DIR}/include/wintun/bin/amd64/wintun.dll")
	set(WINDIVERT_DLL_PATH "${CMAKE_CURRENT_SOURCE_DIR}/include/windivert/x64/windivert.dll")
	set(WINDIVERT_DRIVER_PATH "${CMAKE_CURRENT_SOURCE_DIR}/include/windivert/x64/WinDivert64.sys")

elseif(${CMAKE_SYSTEM_NAME} STREQUAL "Linux")

endif()

# Libs
add_library(${QVPN_LIBRARY_NAME} STATIC ${lib_incl} ${lib_src})

# json подключение
FetchContent_Declare(
	json 
	URL https://github.com/nlohmann/json/releases/download/v3.12.0/json.tar.xz
)
FetchContent_MakeAvailable(json)

# link json to QVPN library
target_link_libraries(${QVPN_LIBRARY_NAME} PUBLIC nlohmann_json::nlohmann_json)

# whitelists
file(GLOB whitelists_list "${CMAKE_CURRENT_SOURCE_DIR}/data/*.qwlist")


# Executables
if(${QVPN_BUILD_SERVER} OR ${QVPN_BUILD_ALL})

	message("QVPN Server App is building...")
	
	file(GLOB_RECURSE server_inc "${QVPN_SERVER_APP_PATH}/include/*.hpp")
	file(GLOB_RECURSE server_src "${QVPN_SERVER_APP_PATH}/src/*.cpp")
	add_executable("${QVPN_SERVER_APP_NAME}" ${server_inc} ${server_src})

	if(${CMAKE_SYSTEM_NAME} STREQUAL "Linux")

		if(${QVPN_BUILD_BPF_FILTER})
			# Пути
			set(LIBBPF_SRC    "${CMAKE_CURRENT_SOURCE_DIR}/include/libbpf")
			set(LIBBPF_BUILD  ${CMAKE_BINARY_DIR}/libbpf_build)
			set(LIBBPF_INSTALL ${CMAKE_BINARY_DIR}/libbpf_install)

			file(MAKE_DIRECTORY ${LIBBPF_INSTALL}/include)
			file(MAKE_DIRECTORY ${LIBBPF_INSTALL}/lib)

			ExternalProject_Add(libbpf_ext
				SOURCE_DIR      ${LIBBPF_SRC}
				CONFIGURE_COMMAND ""   # не используем configure
				BUILD_COMMAND   make -C ${LIBBPF_SRC}/src
								BUILD_STATIC_ONLY=1
								OBJDIR=${LIBBPF_BUILD}
								LIBDIR=${LIBBPF_INSTALL}/lib
								INCLUDEDIR=${LIBBPF_INSTALL}/include
								install
				INSTALL_COMMAND ""     # make install уже всё сделал
				BUILD_BYPRODUCTS ${LIBBPF_INSTALL}/lib/libbpf.a
			)

			# Импортированная цель для libbpf
			add_library(libbpf STATIC IMPORTED GLOBAL)
			set_target_properties(libbpf PROPERTIES
				IMPORTED_LOCATION             ${LIBBPF_INSTALL}/lib/libbpf.a
				INTERFACE_INCLUDE_DIRECTORIES ${LIBBPF_INSTALL}/include
			)
			add_dependencies(libbpf libbpf_ext)
			# Линкуем libbpf и системные зависимости (elf, z)
			target_link_libraries(${QVPN_LIBRARY_NAME} PRIVATE libbpf elf z)
			target_include_directories(${QVPN_LIBRARY_NAME} PUBLIC "${LIBBPF_INSTALL}/include")

			# Опционально: автоматическая компиляция eBPF‑программы
			add_custom_command(
				OUTPUT ${TARGET_DIRECTORY}/filter.bpf.o
				COMMAND clang -target bpf -g -O2 
					-I ${LIBBPF_SRC}/src
					-c "${CMAKE_CURRENT_SOURCE_DIR}/${QVPN_SOCKET_FILTER_PATH}/src/${CMAKE_SYSTEM_NAME}/bpf/bpf_filter.c" 
					-o ${TARGET_DIRECTORY}/filter.bpf.o
				DEPENDS "./${QVPN_SOCKET_FILTER_PATH}/src/${CMAKE_SYSTEM_NAME}/bpf/bpf_filter.c"
				COMMENT "Compile filter.bpf.o to ${TARGET_DIRECTORY}"
			)
			add_custom_target(bpf_prog DEPENDS ${TARGET_DIRECTORY}/filter.bpf.o)

			add_dependencies(${QVPN_LIBRARY_NAME} bpf_prog)
		else()
			
			set(PRECOMPILED_BPF_FILTER "${CMAKE_CURRENT_SOURCE_DIR}/data/filter.bpf.o")
			add_custom_command(
			TARGET ${QVPN_SERVER_APP_NAME} POST_BUILD
			COMMAND ${CMAKE_COMMAND} -E copy_if_different 
					${PRECOMPILED_BPF_FILTER} 
					${TARGET_DIRECTORY}/${filename} 
			COMMENT "Copying ${filename} to ${TARGET_DIRECTORY} directory\n"
		)

		endif()
		# Подключение libmnl и libnfnl
		
		# Определяем пути, куда ExternalProject установит библиотеку
		set(MNL_INSTALL_DIR ${CMAKE_BINARY_DIR}/libmnl_install)
		set(MNL_INCLUDE_DIR ${MNL_INSTALL_DIR}/include)
		set(MNL_LIBRARY ${MNL_INSTALL_DIR}/lib/libmnl.a) # Или .so, в зависимости от сборки

		ExternalProject_Add(libmnl_ext
			SOURCE_DIR ${CMAKE_MODULE_PATH}/libmnl
			CONFIGURE_COMMAND sh autogen.sh && ./configure --prefix=${MNL_INSTALL_DIR} --disable-shared --enable-static
			BUILD_COMMAND make
			INSTALL_COMMAND make install
			BUILD_IN_SOURCE 1
			BUILD_BYPRODUCTS ${MNL_LIBRARY}
		)
		file(MAKE_DIRECTORY ${MNL_INCLUDE_DIR})
		# Создаём "пустую" цель-библиотеку, которую сможет использовать ваш проект
		add_library(libmnl STATIC IMPORTED GLOBAL)
		add_dependencies(libmnl libmnl_ext) # Говорим, что цель зависит от сборки ExternalProject

		set_target_properties(libmnl PROPERTIES
			IMPORTED_LOCATION ${MNL_LIBRARY}
			INTERFACE_INCLUDE_DIRECTORIES ${MNL_INCLUDE_DIR}
		)

		target_include_directories(${QVPN_LIBRARY_NAME} PUBLIC "${MNL_INCLUDE_DIR}")

		set(NFTNL_INSTALL_DIR ${CMAKE_BINARY_DIR}/libnftnl_install)
		set(NFTNL_INCLUDE_DIR ${NFTNL_INSTALL_DIR}/include)
		set(NFTNL_LIBRARY ${NFTNL_INSTALL_DIR}/lib/libnftnl.a)

		set(LIBMNL_CFLAGS "-I${MNL_INSTALL_DIR}/include")
		set(LIBMNL_LIBS "-L${MNL_INSTALL_DIR}/lib -lmnl")

		ExternalProject_Add(libnftnl_ext
			SOURCE_DIR ${CMAKE_MODULE_PATH}/libnftnl
			CONFIGURE_COMMAND sh -c "PKG_CONFIG_PATH=${MNL_INSTALL_DIR}/lib/pkgconfig sh autogen.sh && PKG_CONFIG_PATH=${MNL_INSTALL_DIR}/lib/pkgconfig ./configure --prefix=${NFTNL_INSTALL_DIR} --disable-shared --enable-static"
			BUILD_COMMAND make
			INSTALL_COMMAND make install
			BUILD_IN_SOURCE 1
			BUILD_BYPRODUCTS ${NFTNL_LIBRARY}
			# Важно: libnftnl зависит от libmnl. Указываем, что её надо собрать после.
			DEPENDS libmnl_ext
		)
		file(MAKE_DIRECTORY ${NFTNL_INCLUDE_DIR})
		add_library(libnftnl STATIC IMPORTED GLOBAL)
		add_dependencies(libnftnl libnftnl_ext)

		set_target_properties(libnftnl PROPERTIES
			IMPORTED_LOCATION ${NFTNL_LIBRARY}
			INTERFACE_INCLUDE_DIRECTORIES ${NFTNL_INCLUDE_DIR}
		)

		add_dependencies(${QVPN_LIBRARY_NAME} libnftnl) 

		target_include_directories(${QVPN_LIBRARY_NAME} PUBLIC "${NFTNL_INCLUDE_DIR}")


		set(NFTABLES_INSTALL_DIR ${CMAKE_BINARY_DIR}/nftables_install)
		set(NFTABLES_INCLUDE_DIR ${NFTABLES_INSTALL_DIR}/include)
		set(NFTABLES_LIBRARY ${NFTABLES_INSTALL_DIR}/lib/libnftables.a) # Или .so, в зависимости от сборки

		set(NFTABLES_PKG_CONFIG_PATH ${NFTABLES_INSTALL_DIR}/lib/pkgconfig)

		ExternalProject_Add(nftables_ext
			SOURCE_DIR ${CMAKE_MODULE_PATH}/nftables
			CONFIGURE_COMMAND sh -c "PKG_CONFIG_PATH=${MNL_INSTALL_DIR}/lib/pkgconfig:${NFTNL_INSTALL_DIR}/lib/pkgconfig sh autogen.sh && PKG_CONFIG_PATH=${MNL_INSTALL_DIR}/lib/pkgconfig:${NFTNL_INSTALL_DIR}/lib/pkgconfig ./configure --prefix=${NFTABLES_INSTALL_DIR} --disable-shared --enable-static --disable-man-doc --with-mini-gmp --without-cli"
			BUILD_COMMAND make
			INSTALL_COMMAND make install
			BUILD_IN_SOURCE 1
			BUILD_BYPRODUCTS ${NFTABLES_LIBRARY}
			DEPENDS libmnl_ext libnftnl_ext
		)
		file(MAKE_DIRECTORY ${NFTABLES_INCLUDE_DIR})
		# Создаём "пустую" цель-библиотеку, которую сможет использовать ваш проект
		add_library(nftables STATIC IMPORTED GLOBAL)
		add_dependencies(nftables nftables_ext) # Говорим, что цель зависит от сборки ExternalProject

		set_target_properties(nftables PROPERTIES
			IMPORTED_LOCATION ${NFTABLES_LIBRARY}
			INTERFACE_INCLUDE_DIRECTORIES ${NFTABLES_INCLUDE_DIR}
		)

		target_link_libraries(${QVPN_LIBRARY_NAME} PRIVATE nftables libnftnl libmnl)
		target_include_directories(${QVPN_LIBRARY_NAME} PUBLIC "${NFTABLES_INCLUDE_DIR}")

		add_dependencies(${QVPN_LIBRARY_NAME} nftables)

	endif()

	if(${CMAKE_SYSTEM_NAME} STREQUAL "Windows")
		set_target_properties(${QVPN_SERVER_APP_NAME} PROPERTIES
			LINK_FLAGS "/MANIFESTUAC:\"level='requireAdministrator' uiAccess='false'\""
		)

	elseif(${CMAKE_SYSTEM_NAME} STREQUAL "Linux")

		# TODO: добавить требования sudo

	endif()
	# set working directory for vc
	set_target_properties("${QVPN_SERVER_APP_NAME}" PROPERTIES VS_DEBUGGER_WORKING_DIRECTORY ${CMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE})
	
	# include server app headers
	include_directories("${QVPN_SERVER_APP_PATH}/include")
	
	# link QVPN library
	target_link_libraries(${QVPN_SERVER_APP_NAME} PRIVATE ${QVPN_LIBRARY_NAME})
	# link arg parse library
	target_link_libraries(${QVPN_SERVER_APP_NAME} PRIVATE argparse)
	
	# Подключение sqlite3 к Server App
	set(SQLITE3_PATH "${CMAKE_CURRENT_SOURCE_DIR}/include/sqlite3")

	
	if(${CMAKE_SYSTEM_NAME} STREQUAL "Windows")

		
		#include_directories(${SQLITE3_PATH})
		#link_directories(${SQLITE3_PATH})
		target_include_directories(${QVPN_SERVER_APP_NAME} PRIVATE ${SQLITE3_PATH})
		target_link_directories(${QVPN_SERVER_APP_NAME} PRIVATE ${SQLITE3_PATH})

		# Копирование sqlite3.dll
		add_custom_command(
			TARGET ${QVPN_SERVER_APP_NAME} POST_BUILD
			COMMAND ${CMAKE_COMMAND} -E copy_if_different 
					"${SQLITE3_PATH}/sqlite3.dll" 
					"${TARGET_DIRECTORY}/sqlite3.dll" 
			COMMENT "Copying sqlite3.dll ${TARGET_DIRECTORY} directory\n"
			)

	elseif(${CMAKE_SYSTEM_NAME} STREQUAL "Linux")

		# Создаем библиотеку из локального файла
		add_library(sqlite3 STATIC ${SQLITE3_PATH}/sqlite3.c)

		# Указываем, где искать заголовочный файл sqlite3.h
		target_include_directories(sqlite3 PUBLIC ${SQLITE3_PATH})

		target_link_libraries(${QVPN_SERVER_APP_NAME} PRIVATE sqlite3)

	endif()
	# Копирование всех белых списков с расширением qwlist для server app
	foreach(file_ IN ITEMS ${whitelists_list})

		add_custom_command(
			TARGET ${QVPN_SERVER_APP_NAME} POST_BUILD
			COMMAND ${CMAKE_COMMAND} -E copy_if_different 
					${file_} 
					${TARGET_DIRECTORY}/${filename} 
			COMMENT "Copying ${file_} to ${TARGET_DIRECTORY} directory\n"
		)

	endforeach()
	
	
	set(server_settings "${CMAKE_CURRENT_SOURCE_DIR}/data/server_settings_example.json")

	# Копирование шаблонного файла с настройками
	add_custom_command(
		TARGET ${QVPN_SERVER_APP_NAME} POST_BUILD
		COMMAND ${CMAKE_COMMAND} -E copy_if_different 
				${server_settings} 
				"${TARGET_DIRECTORY}/server_settings.json" 
		COMMENT "Copying server settings ${TARGET_DIRECTORY} directory\n"
		)
	
	
	set(database_path "${CMAKE_CURRENT_SOURCE_DIR}/data/db_example.sqlite3")
	
	# Копирование базы данных
	add_custom_command(
		TARGET ${QVPN_SERVER_APP_NAME} POST_BUILD
		COMMAND ${CMAKE_COMMAND} -E copy_if_different 
				${database_path} 
				"${TARGET_DIRECTORY}/server_database.sqlite3" 
		COMMENT "Copying database ${TARGET_DIRECTORY} directory\n"
		)
endif()


if(QVPN_BUILD_CLIENT OR QVPN_BUILD_ALL)
	message("QVPN Client App is building...")
	file(GLOB_RECURSE client_src "${QVPN_CLIENT_APP_PATH}/src/*.cpp")
	add_executable("${QVPN_CLIENT_APP_NAME}" ${client_src})
	set_target_properties(${QVPN_CLIENT_APP_NAME} PROPERTIES
        LINK_FLAGS "/MANIFESTUAC:\"level='requireAdministrator' uiAccess='false'\""
    )
	
	# set working directory for vs
	set_target_properties("${QVPN_CLIENT_APP_NAME}" PROPERTIES VS_DEBUGGER_WORKING_DIRECTORY ${CMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE})
	
	# link QVPN Library
	target_link_libraries(${QVPN_CLIENT_APP_NAME} PRIVATE ${QVPN_LIBRARY_NAME})
	# link arg parse library
	target_link_libraries(${QVPN_CLIENT_APP_NAME} PRIVATE argparse)
	
	# Копирование всех белых списков с расширением qwlist для client app
	foreach(file_ IN ITEMS ${whitelists_list})

		add_custom_command(
			TARGET ${QVPN_CLIENT_APP_NAME} POST_BUILD
			COMMAND ${CMAKE_COMMAND} -E copy_if_different 
					${file_} 
					"${TARGET_DIRECTORY}/${filename}" 
			COMMENT "Copying ${file_} to ${TARGET_DIRECTORY} directory\n"
		)

	endforeach()

	set(client_settings "${CMAKE_CURRENT_SOURCE_DIR}/data/client_settings_example.json")

	# Копирование шаблонного файла с настройками
	add_custom_command(
		TARGET ${QVPN_CLIENT_APP_NAME} POST_BUILD
		COMMAND ${CMAKE_COMMAND} -E copy_if_different 
				${client_settings} 
				"${TARGET_DIRECTORY}/client_settings.json" 
		COMMENT "Copying client settings ${TARGET_DIRECTORY} directory\n"
		)
	
endif()


if(${CMAKE_SYSTEM_NAME} STREQUAL "Windows")
	# Копирование dll wintun
	add_custom_command(
		TARGET ${QVPN_LIBRARY_NAME} POST_BUILD 
		COMMAND ${CMAKE_COMMAND} -E copy_if_different
				${WINTUN_DLL_PATH}
				${TARGET_DIRECTORY}/wintun.dll
		COMMENT "Copying wintun.dll to ${TARGET_DIRECTORY} directory\n"
	)


	# Копирование dll windivert
	add_custom_command(
		TARGET ${QVPN_LIBRARY_NAME} POST_BUILD 
		COMMAND ${CMAKE_COMMAND} -E copy_if_different
				${WINDIVERT_DLL_PATH}
				${TARGET_DIRECTORY}/windivert.dll
		COMMENT "Copying windivert.dll to ${TARGET_DIRECTORY} directory\n"
	)

	# Копирование драйвера windivert
	add_custom_command(
		TARGET ${QVPN_LIBRARY_NAME} POST_BUILD 
		COMMAND ${CMAKE_COMMAND} -E copy_if_different
				${WINDIVERT_DRIVER_PATH}
				${TARGET_DIRECTORY}/WinDivert64.sys
		COMMENT "Copying WinDivert64.sys to ${TARGET_DIRECTORY} directory\n"
	)

elseif(${CMAKE_SYSTEM_NAME} STREQUAL "Linux")



endif()


if(QVPN_BUILD_TEST_ENVIROMENT)

	if(${CMAKE_SYSTEM_NAME} STREQUAL "Windows")

		file(GLOB user_client_windows_src "${QVPN_TEST_USER_CLIENT_WINDOWS_APP_PATH}/*.cpp")
		add_executable(${QVPN_TEST_USER_CLIENT_WINDOWS_NAME} ${user_client_windows_src})

	elseif(${CMAKE_SYSTEM_NAME} STREQUAL "Linux")

		file(GLOB user_server_src "${QVPN_TEST_USER_SERVER_LINUX_APP_PATH}/*.cpp")
		file(GLOB user_client_linux_src "${QVPN_TEST_USER_CLIENT_LINUX_APP_PATH}/*.cpp")

		add_executable(${QVPN_TEST_USER_SERVER_LINUX_NAME} ${user_server_src})
		add_executable(${QVPN_TEST_USER_CLIENT_LINUX_NAME} ${user_client_linux_src})

	endif()

endif()


#install(FILES ${WINTUN_DLL_PATH} DESTINATION ${TARGET_DIRECTORY})  # cmake --build . --target install - запуск