#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace CrashHelper {

class FixedBufferWriter {
public:
    FixedBufferWriter(char* Buffer, size_t Capacity) noexcept;

    FixedBufferWriter& appendChar(char Ch) noexcept;
    FixedBufferWriter& appendStr(const char* Str) noexcept;
    FixedBufferWriter& appendView(std::string_view View) noexcept;
    FixedBufferWriter& appendRepeat(char Ch, size_t Count) noexcept;
    FixedBufferWriter& appendDec(uint64_t Value, unsigned MinWidth = 0) noexcept;
    FixedBufferWriter& appendSignedDec(int64_t Value) noexcept;
    FixedBufferWriter&
    appendHex(uint64_t Value, unsigned MinWidth = 0, bool Prefix = true, bool Uppercase = false) noexcept;
    FixedBufferWriter& appendPtr(uint64_t Address) noexcept;
    FixedBufferWriter& appendNewline() noexcept;

    void clear() noexcept;

    [[nodiscard]] const char* c_str() const noexcept {
        return Buf;
    }
    [[nodiscard]] size_t size() const noexcept {
        return Len;
    }
    [[nodiscard]] size_t capacity() const noexcept {
        return Cap;
    }
    [[nodiscard]] std::string_view view() const noexcept {
        return {Buf, Len};
    }

private:
    void terminate() const noexcept;

    char*  Buf = nullptr;
    size_t Cap = 0;
    size_t Len = 0;
};

struct UtcDateTime {
    int64_t  Year   = 1970;
    unsigned Month  = 1;
    unsigned Day    = 1;
    unsigned Hour   = 0;
    unsigned Minute = 0;
    unsigned Second = 0;
};

[[nodiscard]] UtcDateTime breakDownUtcSeconds(int64_t EpochSeconds) noexcept;

void formatUtcCompact(const UtcDateTime& Dt, FixedBufferWriter& Out) noexcept;
void formatUtcIso8601(const UtcDateTime& Dt, FixedBufferWriter& Out) noexcept;

[[nodiscard]] size_t convertUtf8ToUtf16Le(const char* Src, size_t SrcLen, uint16_t* Dst, size_t DstCapacity) noexcept;

} // namespace CrashHelper
