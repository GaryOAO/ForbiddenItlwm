// Companion low-latency Skywalk interface (llw0) for AWDL / Continuity Camera.
// Subclasses IO80211InfraInterface directly (matching AppleBCMWLANLowLatencyInterface's
// IO80211Family contract) so the same class builds cleanly for Tahoe, Sequoia and Sonoma
// without any Broadcom-private vtable slots.
#pragma once

#include <AWDLDataFrame.hpp>
#include <Airport/Apple80211.h>
#include <Airport/IOSkywalkPacketBufferPool.h>
#include <Airport/IOSkywalkQueueFactories.h>

class ItlAWDLInterface;
class IO80211Controller;

class ItlLLWInterface : public IO80211InfraInterface {
    OSDeclareDefaultStructors(ItlLLWInterface)
public:
    void free() override;
    void stop(IOService *provider) override;
    IOReturn setPowerState(unsigned long powerStateOrdinal, IOService *whatDevice) override;
    const char *getBSDNamePrefix() override { return "llw"; }
    SInt32 initBSDInterfaceParameters(ifnet_init_eparams *params, sockaddr_dl **lladdr) override;
    IOReturn processBSDCommand(struct __ifnet *interface, unsigned int cmd, void *data) override;
    SInt32 setInterfaceEnable(bool enable) override;
#if defined(AIRPORT_WCL) && __IO80211_TARGET == __MAC_15_2
    IOReturn setMacAddress(ether_addr &addr) override { updateMacAddress(addr); return kIOReturnSuccess; }
#elif defined(AIRPORT_WCL)
    IOReturn setMacAddress(mloAddrArray &addrs) override {
        ether_addr addr = {};
        memcpy(&addr, &addrs, sizeof(addr));
        updateMacAddress(addr);
        return kIOReturnSuccess;
    }
#endif

    IOReturn initializeNetwork(IO80211Controller *controller,
                               ItlAWDLInterface *parent,
                               IOWorkLoop *workLoop,
                               const ether_addr &address);
    bool deliverDataFrame(const ItlAWDL::DataFrameView &view);
    bool serviceTransmit();
    void prepareForTeardown();
    void releaseNetworkResources();
    void updateMacAddress(const ether_addr &address);

private:
    static UInt32 handleTransmitSubmission(OSObject *owner, IOSkywalkTxSubmissionQueue *queue,
                                           IOSkywalkPacket *const *packets, UInt32 count,
                                           void *refcon);
    static UInt32 handleReceiveSupply(OSObject *owner, IOSkywalkRxSubmissionQueue *queue,
                                      IOSkywalkPacket *const *packets, UInt32 count,
                                      void *refcon);
    UInt32 acceptTransmit(IOSkywalkPacket *const *packets, UInt32 count);
    void drainTransmitDone();

    ItlAWDLInterface *parentAWDL = nullptr;
    IOWorkLoop *queueWorkLoop = nullptr;
    IOSkywalkPacketBufferPool *txPool = nullptr;
    IOSkywalkPacketBufferPool *rxPool = nullptr;
    IOEventSource *packetQueues[4] = {};
    UInt32 addedQueues = 0;
    bool nativeStarted = false;
    bool registrationAttempted = false;
    bool dataTransmitEnabled = false;
    volatile bool stopping = false;
    uint8_t localFrameAddress[6] = {};
    uint8_t uniqueId[8] = {};

    static constexpr unsigned transmitDoneCapacity = 2048;
    IOSkywalkPacket *transmitDone[transmitDoneCapacity] = {};
    unsigned transmitDoneCount = 0;
    bool returningTx = false;
    uint32_t txNotTaken = 0, txCompletionErrors = 0;
    uint32_t txQueueCapacity = 1024;
    uint32_t txCompleteBatch = 256;

    uint32_t rxDelivered = 0;
    uint32_t rxAllocFail = 0;
    uint32_t rxPrepFail = 0;
    uint32_t rxQueueFail = 0;
    uint32_t txOffered = 0;
    uint32_t txAccepted = 0;
    uint32_t txDropped = 0;
};
