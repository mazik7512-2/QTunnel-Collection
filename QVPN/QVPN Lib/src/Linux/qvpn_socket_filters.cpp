#include <qvpn_socket_filters.hpp>
#include <netinet/in.h>


QVPN::NetTools::QVPN_SocketFilter::QVPN_SocketFilter(const QVPN::Core::QVPNSocketData& s_data, bool accept)
{
    filter_.net_proto = static_cast<UByte>(s_data.net_proto);
    filter_.transport_proto = static_cast<UByte>(s_data.transport_proto);

    switch (s_data.net_proto)
    {
    case QVPN::Core::NetProtocol::IPv4:
        filter_.dst_ip = htonl(s_data.local_addr.to_uint());
        filter_.src_ip = htonl(s_data.remote_addr.to_uint());
        break;
    case QVPN::Core::NetProtocol::IPv6:
        break;
    default:
        break;
    }

    filter_.dst_port = htons(s_data.local_port);
    filter_.src_port = htons(s_data.remote_port);

    filter_.allow = accept;
}

QVPN::NetTools::QVPN_SocketFilter::QVPN_SocketFilter(const QVPN::Core::QVPNServerSocketData& s_data, bool accept)
{
    filter_.net_proto = static_cast<UByte>(s_data.net_proto);
    filter_.transport_proto = static_cast<UByte>(s_data.transport_proto);

    switch (s_data.net_proto)
    {
    case QVPN::Core::NetProtocol::IPv4:
        filter_.dst_ip = htonl(s_data.server_local_addr.to_uint());
        filter_.src_ip = htonl(s_data.remote_addr.to_uint());
        break;
    case QVPN::Core::NetProtocol::IPv6:
        break;
    default:
        break;
    }

    filter_.dst_port = htons(s_data.local_port);
    filter_.src_port = htons(s_data.remote_port);

    filter_.allow = accept;
}


void QVPN::NetTools::QVPN_SocketFilter::ipv4()
{
    filter_.net_proto = static_cast<UByte>(NetProtocol::IPv4);
}

void QVPN::NetTools::QVPN_SocketFilter::ipv6()
{
    filter_.net_proto = static_cast<UByte>(NetProtocol::IPv6);
}

void QVPN::NetTools::QVPN_SocketFilter::net_ver(UByte net)
{
    filter_.net_proto = net;
}

void QVPN::NetTools::QVPN_SocketFilter::src(const NetAddr & addr)
{
    auto addr_type = addr.get_addr_family();
    switch (addr_type) {
    case NetProtocol::IPv4:
        filter_.src_ip = htonl(addr.to_uint());
        break;
    case NetProtocol::IPv6:
        break;
    default:
        break;
    }
}

void QVPN::NetTools::QVPN_SocketFilter::dst(const NetAddr & addr)
{
    auto addr_type = addr.get_addr_family();
    switch (addr_type) {
    case NetProtocol::IPv4:
        filter_.dst_ip = htonl(addr.to_uint());
        break;
    case NetProtocol::IPv6:
        break;
    default:
        break;
    }
}

void QVPN::NetTools::QVPN_SocketFilter::src_port(UShort port)
{
    filter_.src_port = htons(port);
}

void QVPN::NetTools::QVPN_SocketFilter::dst_port(UShort port)
{
    filter_.dst_port = htons(port);
}

void QVPN::NetTools::QVPN_SocketFilter::tcp()
{
    filter_.transport_proto = static_cast<UByte>(TransportProtocol::TCP);
}

void QVPN::NetTools::QVPN_SocketFilter::udp()
{
    filter_.transport_proto = static_cast<UByte>(TransportProtocol::UDP);
}

void QVPN::NetTools::QVPN_SocketFilter::custom_protocol(UByte proto)
{
    filter_.transport_proto = proto;
}

void QVPN::NetTools::QVPN_SocketFilter::allow(bool set)
{
    filter_.allow = set;
}

QVPN::NetTools::QVPN_SocketFilter::SocketFilter_t& QVPN::NetTools::QVPN_SocketFilter::get_filters()
{
    return filter_;
}
