#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "process_map.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

#include <cstring>
#include <vector>

namespace netprof {
namespace {

std::string extract_basename(const char* full_path) {
    const char* slash = std::strrchr(full_path, '\\');
    const char* fslash = std::strrchr(full_path, '/');
    const char* base = slash ? slash + 1 : (fslash ? fslash + 1 : full_path);
    return base[0] != '\0' ? std::string(base) : "unknown";
}

bool is_inactive_tcp_state(DWORD state) noexcept {
    return state == MIB_TCP_STATE_CLOSED ||
           state == MIB_TCP_STATE_LISTEN ||
           state == MIB_TCP_STATE_TIME_WAIT ||
           state == MIB_TCP_STATE_DELETE_TCB;
}

// Windows GetPerTcpConnectionEStats returns NO_ERROR with uninitialized ROD memory when
// EnableCollection is FALSE (e.g. without elevation), so RW state must be verified first.
void read_tcp_estats(const MIB_TCPROW_OWNER_PID& row, bool enable_if_needed, ProcessSocketRecord& rec) {
    MIB_TCPROW tcp_row{};
    tcp_row.dwState = row.dwState;
    tcp_row.dwLocalAddr = row.dwLocalAddr;
    tcp_row.dwLocalPort = row.dwLocalPort;
    tcp_row.dwRemoteAddr = row.dwRemoteAddr;
    tcp_row.dwRemotePort = row.dwRemotePort;

    if (enable_if_needed) {
        TCP_ESTATS_PATH_RW_v0 enable_path{};
        enable_path.EnableCollection = TRUE;
        SetPerTcpConnectionEStats(&tcp_row, TcpConnectionEstatsPath,
                                  reinterpret_cast<PUCHAR>(&enable_path), 0, sizeof(enable_path), 0);

        TCP_ESTATS_DATA_RW_v0 enable_data{};
        enable_data.EnableCollection = TRUE;
        SetPerTcpConnectionEStats(&tcp_row, TcpConnectionEstatsData,
                                  reinterpret_cast<PUCHAR>(&enable_data), 0, sizeof(enable_data), 0);
    }

    TCP_ESTATS_PATH_RW_v0 path_rw{};
    TCP_ESTATS_PATH_ROD_v0 path_rod{};
    if (GetPerTcpConnectionEStats(&tcp_row, TcpConnectionEstatsPath,
                                  reinterpret_cast<PUCHAR>(&path_rw), 0, sizeof(path_rw),
                                  nullptr, 0, 0,
                                  reinterpret_cast<PUCHAR>(&path_rod), 0, sizeof(path_rod)) == NO_ERROR &&
        path_rw.EnableCollection) {
        if (path_rod.SampleRtt > 0 && path_rod.SampleRtt < 60000) {
            rec.rtt_ms = path_rod.SampleRtt;
        }
    }

    TCP_ESTATS_DATA_RW_v0 data_rw{};
    TCP_ESTATS_DATA_ROD_v0 data_rod{};
    if (GetPerTcpConnectionEStats(&tcp_row, TcpConnectionEstatsData,
                                  reinterpret_cast<PUCHAR>(&data_rw), 0, sizeof(data_rw),
                                  nullptr, 0, 0,
                                  reinterpret_cast<PUCHAR>(&data_rod), 0, sizeof(data_rod)) == NO_ERROR &&
        data_rw.EnableCollection) {
        rec.kernel_bytes_in = data_rod.DataBytesIn;
        rec.kernel_bytes_out = data_rod.DataBytesOut;
        rec.has_estats = true;
    }
}

} // namespace

std::string ProcessMapper::lookup_process_name(uint32_t pid) {
    if (pid == 0) return "Idle";
    if (pid == 4) return "System";

    const auto it = pid_name_cache_.find(pid);
    if (it != pid_name_cache_.end()) {
        return it->second;
    }

    std::string resolved = "pid-" + std::to_string(pid);
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (proc != nullptr) {
        char path_buf[MAX_PATH]{};
        DWORD len = MAX_PATH;
        if (QueryFullProcessImageNameA(proc, 0, path_buf, &len) != FALSE) {
            resolved = extract_basename(path_buf);
        }
        CloseHandle(proc);
    }
    pid_name_cache_.emplace(pid, resolved);
    return resolved;
}

void ProcessMapper::refresh(bool try_enable_estats) {
    std::unordered_map<FlowKey, ProcessSocketRecord, FlowKeyHash> fresh;
    if (pid_name_cache_.size() > 1024) {
        pid_name_cache_.clear();
    }

    DWORD tcp_size = 0;
    GetExtendedTcpTable(nullptr, &tcp_size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (tcp_size > 0) {
        tcp_size += 4096;
        std::vector<uint8_t> buf(tcp_size);
        if (GetExtendedTcpTable(buf.data(), &tcp_size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                const auto& row = table->table[i];
                if (is_inactive_tcp_state(row.dwState) || row.dwRemoteAddr == 0 || row.dwOwningPid == 0) {
                    continue;
                }

                ProcessSocketRecord rec;
                rec.key.protocol = IPPROTO_TCP;
                rec.key.local_ip = ntohl(row.dwLocalAddr);
                rec.key.remote_ip = ntohl(row.dwRemoteAddr);
                rec.key.local_port = ntohs(static_cast<u_short>(row.dwLocalPort));
                rec.key.remote_port = ntohs(static_cast<u_short>(row.dwRemotePort));
                rec.pid = row.dwOwningPid;
                rec.process_name = lookup_process_name(rec.pid);
                rec.is_established = (row.dwState == MIB_TCP_STATE_ESTAB);

                if (rec.is_established) {
                    read_tcp_estats(row, try_enable_estats, rec);
                }
                fresh.insert_or_assign(rec.key, std::move(rec));
            }
        }
    }

    DWORD tcp6_size = 0;
    GetExtendedTcpTable(nullptr, &tcp6_size, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
    if (tcp6_size > 0) {
        tcp6_size += 4096;
        std::vector<uint8_t> buf(tcp6_size);
        if (GetExtendedTcpTable(buf.data(), &tcp6_size, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            const auto* table = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                const auto& row = table->table[i];
                if (is_inactive_tcp_state(row.dwState) || row.dwOwningPid == 0) {
                    continue;
                }
                const auto* r6 = reinterpret_cast<const IN6_ADDR*>(row.ucRemoteAddr);
                if (IN6_IS_ADDR_UNSPECIFIED(r6) || IN6_IS_ADDR_LOOPBACK(r6)) {
                    continue;
                }

                uint32_t synthetic_ip = 2166136261U;
                for (uint8_t b : row.ucRemoteAddr) {
                    synthetic_ip = (synthetic_ip ^ b) * 16777619U;
                }
                if (synthetic_ip == 0 || synthetic_ip == 0x7F000001U) {
                    synthetic_ip = 0xFE000001U;
                }

                char ip6_text[INET6_ADDRSTRLEN]{};
                inet_ntop(AF_INET6, r6, ip6_text, sizeof(ip6_text));

                ProcessSocketRecord rec;
                rec.key.protocol = IPPROTO_TCP;
                rec.key.local_ip = 0xFE000000U;
                rec.key.remote_ip = synthetic_ip;
                rec.key.local_port = ntohs(static_cast<u_short>(row.dwLocalPort));
                rec.key.remote_port = ntohs(static_cast<u_short>(row.dwRemotePort));
                rec.pid = row.dwOwningPid;
                rec.process_name = lookup_process_name(rec.pid);
                rec.ipv6_label = std::string("[") + ip6_text + "]";
                rec.is_established = (row.dwState == MIB_TCP_STATE_ESTAB);
                fresh.insert_or_assign(rec.key, std::move(rec));
            }
        }
    }

    DWORD udp_size = 0;
    GetExtendedUdpTable(nullptr, &udp_size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    if (udp_size > 0) {
        udp_size += 4096;
        std::vector<uint8_t> buf(udp_size);
        if (GetExtendedUdpTable(buf.data(), &udp_size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
            const auto* table = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                const auto& row = table->table[i];
                ProcessSocketRecord rec;
                rec.key.protocol = IPPROTO_UDP;
                rec.key.local_ip = ntohl(row.dwLocalAddr);
                rec.key.remote_ip = 0;
                rec.key.local_port = ntohs(static_cast<u_short>(row.dwLocalPort));
                rec.key.remote_port = 0;
                rec.pid = row.dwOwningPid;
                rec.process_name = lookup_process_name(rec.pid);
                fresh.insert_or_assign(rec.key, std::move(rec));
            }
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    socket_map_ = std::move(fresh);
}

bool ProcessMapper::resolve(const FlowKey& key, uint32_t& out_pid, std::string& out_name, uint32_t& out_rtt_ms) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = socket_map_.find(key);
    if (it == socket_map_.end() && key.protocol == IPPROTO_UDP) {
        FlowKey wildcard = key;
        wildcard.remote_ip = 0;
        wildcard.remote_port = 0;
        it = socket_map_.find(wildcard);
        if (it == socket_map_.end()) {
            wildcard.local_ip = 0;
            it = socket_map_.find(wildcard);
        }
    }
    if (it == socket_map_.end()) {
        return false;
    }
    out_pid = it->second.pid;
    out_name = it->second.process_name;
    out_rtt_ms = it->second.rtt_ms;
    return true;
}

std::vector<ProcessSocketRecord> ProcessMapper::active_sockets() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<ProcessSocketRecord> out;
    out.reserve(socket_map_.size());
    for (const auto& [_, rec] : socket_map_) {
        if (rec.key.remote_ip != 0 && rec.key.remote_ip != 0x7F000001U) {
            out.push_back(rec);
        }
    }
    return out;
}

InterfaceCounters ProcessMapper::read_interface_counters(uint32_t local_ipv4_host_order) const {
    InterfaceCounters totals{};
    ULONG buf_len = 16384;
    std::vector<uint8_t> addr_buf(buf_len);
    NET_LUID target_luid{};
    bool found_luid = false;

    if (GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                             nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(addr_buf.data()), &buf_len) == ERROR_BUFFER_OVERFLOW) {
        addr_buf.resize(buf_len);
    }
    if (GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                             nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(addr_buf.data()), &buf_len) == NO_ERROR) {
        for (auto* ad = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(addr_buf.data()); ad != nullptr; ad = ad->Next) {
            for (auto* ua = ad->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
                if (ua->Address.lpSockaddr && ua->Address.lpSockaddr->sa_family == AF_INET) {
                    const auto* sin = reinterpret_cast<const sockaddr_in*>(ua->Address.lpSockaddr);
                    if (ntohl(sin->sin_addr.s_addr) == local_ipv4_host_order) {
                        target_luid = ad->Luid;
                        found_luid = true;
                        break;
                    }
                }
            }
            if (found_luid) break;
        }
    }

    if (found_luid) {
        MIB_IF_ROW2 if_row{};
        if_row.InterfaceLuid = target_luid;
        if (GetIfEntry2(&if_row) == NO_ERROR) {
            totals.bytes_in = if_row.InOctets;
            totals.bytes_out = if_row.OutOctets;
            totals.packets_in = if_row.InUcastPkts + if_row.InNUcastPkts;
            totals.packets_out = if_row.OutUcastPkts + if_row.OutNUcastPkts;
            return totals;
        }
    }

    PMIB_IF_TABLE2 table = nullptr;
    if (GetIfTable2(&table) == NO_ERROR && table != nullptr) {
        for (ULONG i = 0; i < table->NumEntries; ++i) {
            const auto& row = table->Table[i];
            if (row.OperStatus == IfOperStatusUp && row.Type != IF_TYPE_SOFTWARE_LOOPBACK && row.PhysicalMediumType != NdisPhysicalMediumUnspecified) {
                totals.bytes_in += row.InOctets;
                totals.bytes_out += row.OutOctets;
                totals.packets_in += row.InUcastPkts;
                totals.packets_out += row.OutUcastPkts;
            }
        }
        FreeMibTable(table);
    }
    return totals;
}

} // namespace netprof
