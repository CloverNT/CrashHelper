#include "Common/CrashFormatter.h"

namespace CrashHelper {

FixedBufferWriter::FixedBufferWriter(char* Buffer, size_t Capacity) noexcept : Buf(Buffer), Cap(Capacity) {
    terminate();
}

void FixedBufferWriter::terminate() const noexcept {
    if (Cap != 0 && Buf != nullptr)
        Buf[Len] = '\0';
}

void FixedBufferWriter::clear() noexcept {
    Len = 0;
    terminate();
}

FixedBufferWriter& FixedBufferWriter::appendChar(char Ch) noexcept {
    if (Buf != nullptr && Len + 1 < Cap) {
        Buf[Len++] = Ch;
        terminate();
    }
    return *this;
}

FixedBufferWriter& FixedBufferWriter::appendStr(const char* Str) noexcept {
    if (Str == nullptr)
        return *this;
    while (*Str != '\0')
        appendChar(*Str++);
    return *this;
}

FixedBufferWriter& FixedBufferWriter::appendView(std::string_view View) noexcept {
    for (char Ch: View)
        appendChar(Ch);
    return *this;
}

FixedBufferWriter& FixedBufferWriter::appendRepeat(char Ch, size_t Count) noexcept {
    for (size_t Idx = 0; Idx < Count; ++Idx)
        appendChar(Ch);
    return *this;
}

FixedBufferWriter& FixedBufferWriter::appendDec(uint64_t Value, unsigned MinWidth) noexcept {
    char     Digits[24];
    unsigned Count = 0;
    do {
        Digits[Count++] = static_cast<char>('0' + (Value % 10));
        Value /= 10;
    } while (Value != 0);

    while (Count < MinWidth && Count < sizeof(Digits))
        Digits[Count++] = '0';

    while (Count > 0)
        appendChar(Digits[--Count]);
    return *this;
}

FixedBufferWriter& FixedBufferWriter::appendSignedDec(int64_t Value) noexcept {
    if (Value < 0) {
        appendChar('-');
        const uint64_t Mag = static_cast<uint64_t>(-(Value + 1)) + 1ULL;
        return appendDec(Mag);
    }
    return appendDec(static_cast<uint64_t>(Value));
}

FixedBufferWriter& FixedBufferWriter::appendHex(uint64_t       Value,
                                                const unsigned MinWidth,
                                                const bool     Prefix,
                                                const bool     Uppercase) noexcept {
    static constexpr char LowerDigits[] = "0123456789abcdef";
    static constexpr char UpperDigits[] = "0123456789ABCDEF";
    const char*           Alphabet      = Uppercase ? UpperDigits : LowerDigits;

    char     Digits[16];
    unsigned Count = 0;
    do {
        Digits[Count++] = Alphabet[Value & 0xFU];
        Value >>= 4U;
    } while (Value != 0);

    if (Prefix)
        appendStr("0x");

    while (Count < MinWidth && Count < sizeof(Digits))
        Digits[Count++] = '0';

    while (Count > 0)
        appendChar(Digits[--Count]);
    return *this;
}

FixedBufferWriter& FixedBufferWriter::appendPtr(uint64_t Address) noexcept {
    return appendHex(Address, 16, true, false);
}

FixedBufferWriter& FixedBufferWriter::appendNewline() noexcept {
    return appendChar('\n');
}

UtcDateTime breakDownUtcSeconds(int64_t EpochSeconds) noexcept {
    int64_t Days = EpochSeconds / 86400;
    int64_t Rem  = EpochSeconds % 86400;
    if (Rem < 0) {
        Rem += 86400;
        --Days;
    }

    UtcDateTime Dt{.Hour   = static_cast<unsigned>(Rem / 3600),
                   .Minute = static_cast<unsigned>((Rem % 3600) / 60),
                   .Second = static_cast<unsigned>(Rem % 60)};

    Days += 719468;
    const int64_t  Era = (Days >= 0 ? Days : Days - 146096) / 146097;
    const auto     Doe = static_cast<unsigned>(Days - Era * 146097);
    const unsigned Yoe = (Doe - Doe / 1460 + Doe / 36524 - Doe / 146096) / 365;
    const unsigned Doy = Doe - (365 * Yoe + Yoe / 4 - Yoe / 100);
    const unsigned Mp  = (5 * Doy + 2) / 153;
    Dt.Day             = Doy - (153 * Mp + 2) / 5 + 1;
    Dt.Month           = Mp < 10 ? Mp + 3 : Mp - 9;
    Dt.Year            = static_cast<int64_t>(Yoe) + Era * 400 + (Dt.Month <= 2 ? 1 : 0);
    return Dt;
}

void formatUtcCompact(const UtcDateTime& Dt, FixedBufferWriter& Out) noexcept {
    const uint64_t SafeYear = Dt.Year > 0 ? static_cast<uint64_t>(Dt.Year) : uint64_t{0};
    Out.appendDec(SafeYear, 4)
            .appendDec(Dt.Month, 2)
            .appendDec(Dt.Day, 2)
            .appendChar('-')
            .appendDec(Dt.Hour, 2)
            .appendDec(Dt.Minute, 2)
            .appendDec(Dt.Second, 2);
}

void formatUtcIso8601(const UtcDateTime& Dt, FixedBufferWriter& Out) noexcept {
    const uint64_t SafeYear = Dt.Year > 0 ? static_cast<uint64_t>(Dt.Year) : uint64_t{0};
    Out.appendDec(SafeYear, 4)
            .appendChar('-')
            .appendDec(Dt.Month, 2)
            .appendChar('-')
            .appendDec(Dt.Day, 2)
            .appendChar(' ')
            .appendDec(Dt.Hour, 2)
            .appendChar(':')
            .appendDec(Dt.Minute, 2)
            .appendChar(':')
            .appendDec(Dt.Second, 2)
            .appendStr(" UTC");
}

size_t convertUtf8ToUtf16Le(const char* Src, const size_t SrcLen, uint16_t* Dst, size_t DstCapacity) noexcept {
    if (Src == nullptr || Dst == nullptr || DstCapacity == 0)
        return 0;

    size_t InIdx  = 0;
    size_t OutIdx = 0;
    while (InIdx < SrcLen && OutIdx < DstCapacity) {
        const auto Lead         = static_cast<uint8_t>(Src[InIdx]);
        uint32_t   CodePoint    = 0;
        size_t     ExtraBytes   = 0;
        uint32_t   MinCodePoint = 0;

        if (Lead < 0x80U) {
            CodePoint = Lead;
        } else if ((Lead >> 5U) == 0x6U) {
            CodePoint    = Lead & 0x1FU;
            ExtraBytes   = 1;
            MinCodePoint = 0x80U;
        } else if ((Lead >> 4U) == 0xEU) {
            CodePoint    = Lead & 0x0FU;
            ExtraBytes   = 2;
            MinCodePoint = 0x800U;
        } else if ((Lead >> 3U) == 0x1EU) {
            CodePoint    = Lead & 0x07U;
            ExtraBytes   = 3;
            MinCodePoint = 0x10000U;
        } else {
            Dst[OutIdx++] = 0xFFFDU;
            ++InIdx;
            continue;
        }

        if (InIdx + ExtraBytes >= SrcLen) {
            Dst[OutIdx++] = 0xFFFDU;
            break;
        }

        bool Valid = true;
        for (size_t Step = 1; Step <= ExtraBytes; ++Step) {
            const auto Cont = static_cast<uint8_t>(Src[InIdx + Step]);
            if ((Cont >> 6U) != 0x2U) {
                Valid = false;
                break;
            }
            CodePoint = (CodePoint << 6U) | (Cont & 0x3FU);
        }

        if (!Valid || CodePoint < MinCodePoint || CodePoint > 0x10FFFFU ||
            (CodePoint >= 0xD800U && CodePoint <= 0xDFFFU)) {
            Dst[OutIdx++] = 0xFFFDU;
            ++InIdx;
            continue;
        }

        InIdx += ExtraBytes + 1;
        if (CodePoint >= 0x10000U) {
            if (OutIdx + 1 >= DstCapacity)
                break;
            CodePoint -= 0x10000U;
            Dst[OutIdx++] = static_cast<uint16_t>(0xD800U + (CodePoint >> 10U));
            Dst[OutIdx++] = static_cast<uint16_t>(0xDC00U + (CodePoint & 0x3FFU));
        } else {
            Dst[OutIdx++] = static_cast<uint16_t>(CodePoint);
        }
    }
    return OutIdx;
}

} // namespace CrashHelper
