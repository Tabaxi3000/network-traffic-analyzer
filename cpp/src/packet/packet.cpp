#include "../../include/packet/packet.hpp"
#include <cstring>

namespace {
/*
 * Parse the first question name from a DNS message.
 *
 * DNS is binary: bytes 0-11 are the header, the question section begins at
 * byte 12 as a sequence of length-prefixed labels terminated by a zero
 * byte, e.g. \x03www\x07example\x03com\x00 -> "www.example.com". Pointer
 * compression (top two bits set) is not expected in a question and stops
 * parsing. All reads are bounded by payload_len.
 */
std::string parse_dns_qname(const uint8_t *payload, uint16_t payload_len) {
	constexpr uint16_t DNS_HEADER_LEN = 12;
	if (payload == nullptr || payload_len <= DNS_HEADER_LEN) {
		return {};
	}

	std::string name;
	uint16_t pos = DNS_HEADER_LEN;
	while (pos < payload_len) {
		const uint8_t label_len = payload[pos];
		if (label_len == 0) {
			break; // end of name
		}
		if ((label_len & 0xC0) != 0) {
			break; // compression pointer, not expected in a question
		}
		++pos;
		if (pos + label_len > payload_len) {
			return {}; // truncated / malformed
		}
		if (!name.empty()) {
			name.push_back('.');
		}
		name.append(reinterpret_cast<const char *>(payload + pos), label_len);
		pos += label_len;
	}
	return name;
}
} // namespace

ApplicationProtocol Packet::get_application_protocol() {
	if (payload_ptr != nullptr && payload_len >= 4) {
		if (transport_protocol == TransportProtocol::TCP) {
			if (memcmp(payload_ptr, "GET ", 4) == 0 || memcmp(payload_ptr, "POST", 4) == 0 ||
				memcmp(payload_ptr, "HEAD", 4) == 0 || memcmp(payload_ptr, "PUT ", 4) == 0 ||
				memcmp(payload_ptr, "HTTP", 4) == 0) {
				return ApplicationProtocol::HTTP;
			}
		}

		if ((src_port == 53 || dst_port == 53) && payload_len >= 12) {
			dns_query = parse_dns_qname(payload_ptr, payload_len);
			return ApplicationProtocol::DNS;
		}

		if (transport_protocol == TransportProtocol::TCP) {
			if (payload_ptr[0] == 0x16 && payload_ptr[1] == 0x03) {
				return ApplicationProtocol::HTTPS;
			}
		}
	}

	const uint16_t port = (src_port < dst_port) ? src_port : dst_port;

	if (transport_protocol == TransportProtocol::TCP) {
		switch (port) {
		case 21:
			return ApplicationProtocol::FTP;
		case 22:
			return ApplicationProtocol::SSH;
		case 25:
			return ApplicationProtocol::SMTP;
		case 53:
			return ApplicationProtocol::DNS;
		case 80:
			return ApplicationProtocol::HTTP;
		case 443:
			return ApplicationProtocol::HTTPS;
		default:
			return ApplicationProtocol::UNKNOWN;
		}
	}

	if (transport_protocol == TransportProtocol::UDP) {
		switch (port) {
		case 53:
			return ApplicationProtocol::DNS;
		case 443:
			return ApplicationProtocol::QUIC;
		case 123:
			return ApplicationProtocol::NTP;
		default:
			return ApplicationProtocol::UNKNOWN;
		}
	}

	return ApplicationProtocol::UNKNOWN;
}
