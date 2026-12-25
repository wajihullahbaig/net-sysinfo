#pragma once

#include <string>
#include <string_view>

namespace netprof {

struct GeoLocation {
    bool valid = false;
    double lat = 0.0;
    double lon = 0.0;
    std::string city;
    std::string country;
    std::string isp;
};

void geoip_start();
void geoip_stop();

GeoLocation geoip_self_location();
GeoLocation geoip_lookup_cached(std::string_view ip, std::string_view ptr_hint = {});
GeoLocation geoip_lookup_sync(std::string_view ip, std::string_view ptr_hint = {});
void geoip_enqueue_async(std::string_view ip);

} // namespace netprof
