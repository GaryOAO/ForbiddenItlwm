#ifndef ItlLinkMedium_hpp
#define ItlLinkMedium_hpp

#include <stdint.h>

namespace ItlLinkMedium {

constexpr uint32_t kLinkActiveFlag = 0x00000002U;
constexpr uint32_t kMediumIEEE80211FamilyMask = 0x000000e0U;
constexpr uint32_t kMediumIEEE80211Family = 0x00000080U;
constexpr uint32_t kMediumIEEE80211Auto = 0x00000080U;
constexpr uint32_t kMediumIEEE80211None = 0x00000082U;
constexpr uint64_t kFallbackLinkSpeedBps = 54000000ULL;

inline void resolveMediumAndSpeed(uint32_t status, uint32_t activeMediumType,
                                  uint64_t requestedSpeed, uint64_t bssSpeed,
                                  uint32_t &outMediumType, uint64_t &outSpeed)
{
    if (status & kLinkActiveFlag) {
        if ((activeMediumType & kMediumIEEE80211FamilyMask) == kMediumIEEE80211Family &&
            activeMediumType != kMediumIEEE80211None)
            outMediumType = activeMediumType;
        else
            outMediumType = kMediumIEEE80211Auto;
        outSpeed = requestedSpeed ? requestedSpeed : (bssSpeed ? bssSpeed : kFallbackLinkSpeedBps);
    } else {
        outMediumType = kMediumIEEE80211None;
        outSpeed = 0;
    }
}

}  // namespace ItlLinkMedium

#endif /* ItlLinkMedium_hpp */
