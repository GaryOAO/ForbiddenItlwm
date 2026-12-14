#ifndef ItlLinkMedium_hpp
#define ItlLinkMedium_hpp

#include <stdint.h>

namespace ItlLinkMedium {

constexpr uint32_t kLinkActiveFlag = 0x00000002U;
constexpr uint32_t kMediumEthernetFamilyMask = 0x000000e0U;
constexpr uint32_t kMediumEthernetFamily = 0x00000020U;
constexpr uint32_t kMediumEthernetAuto = 0x00000020U;
constexpr uint32_t kMediumEthernetNone = 0x00000022U;
constexpr uint64_t kFallbackLinkSpeedBps = 54000000ULL;

inline void resolveMediumAndSpeed(uint32_t status, uint32_t activeMediumType,
                                  uint64_t requestedSpeed, uint64_t bssSpeed,
                                  uint32_t &outMediumType, uint64_t &outSpeed)
{
    if (status & kLinkActiveFlag) {
        if ((activeMediumType & kMediumEthernetFamilyMask) == kMediumEthernetFamily &&
            activeMediumType != kMediumEthernetNone)
            outMediumType = activeMediumType;
        else
            outMediumType = kMediumEthernetAuto;
        outSpeed = requestedSpeed ? requestedSpeed : (bssSpeed ? bssSpeed : kFallbackLinkSpeedBps);
    } else {
        outMediumType = kMediumEthernetNone;
        outSpeed = 0;
    }
}

}  // namespace ItlLinkMedium

#endif /* ItlLinkMedium_hpp */
