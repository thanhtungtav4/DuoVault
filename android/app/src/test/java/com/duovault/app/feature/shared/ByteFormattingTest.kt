package com.duovault.app.feature.shared

import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Khóa cách định dạng byte theo locale của app: vi dùng "." nhóm nghìn và "," thập phân,
 * en dùng ngược lại. Cùng kỳ vọng với bản iOS.
 */
class ByteFormattingTest {
    private val vietnamese: Locale = Locale.forLanguageTag("vi")
    private val english: Locale = Locale.forLanguageTag("en")

    @Test
    fun gibibytesNumberVietnamese() {
        assertEquals("5", ByteFormatting.gibibytesNumber(DemoData.OWNED_SPACE_TOTAL_BYTES, vietnamese))
        assertEquals("2", ByteFormatting.gibibytesNumber(DemoData.ownedSpaceUsedBytes, vietnamese))
        assertEquals("3", ByteFormatting.gibibytesNumber(DemoData.ownedSpaceRemainingBytes, vietnamese))
        assertEquals("1,25", ByteFormatting.gibibytesNumber(DemoData.NON_OWNER_MEMBER_CAP_BYTES, vietnamese))
        assertEquals("0,75", ByteFormatting.gibibytesNumber(805_306_368L, vietnamese))
        assertEquals("0", ByteFormatting.gibibytesNumber(0L, vietnamese))
    }

    @Test
    fun gibibytesNumberEnglish() {
        assertEquals("5", ByteFormatting.gibibytesNumber(DemoData.OWNED_SPACE_TOTAL_BYTES, english))
        assertEquals("2", ByteFormatting.gibibytesNumber(DemoData.ownedSpaceUsedBytes, english))
        assertEquals("3", ByteFormatting.gibibytesNumber(DemoData.ownedSpaceRemainingBytes, english))
        assertEquals("1.25", ByteFormatting.gibibytesNumber(DemoData.NON_OWNER_MEMBER_CAP_BYTES, english))
        assertEquals("0.75", ByteFormatting.gibibytesNumber(805_306_368L, english))
        assertEquals("0", ByteFormatting.gibibytesNumber(0L, english))
    }

    @Test
    fun groupedVietnamese() {
        assertEquals("5.368.709.120", ByteFormatting.grouped(DemoData.OWNED_SPACE_TOTAL_BYTES, vietnamese))
        assertEquals("2.147.483.648", ByteFormatting.grouped(DemoData.ownedSpaceUsedBytes, vietnamese))
        assertEquals("1.342.177.280", ByteFormatting.grouped(DemoData.NON_OWNER_MEMBER_CAP_BYTES, vietnamese))
        assertEquals("0", ByteFormatting.grouped(0L, vietnamese))
    }

    @Test
    fun groupedEnglish() {
        assertEquals("5,368,709,120", ByteFormatting.grouped(DemoData.OWNED_SPACE_TOTAL_BYTES, english))
        assertEquals("2,147,483,648", ByteFormatting.grouped(DemoData.ownedSpaceUsedBytes, english))
        assertEquals("1,342,177,280", ByteFormatting.grouped(DemoData.NON_OWNER_MEMBER_CAP_BYTES, english))
        assertEquals("0", ByteFormatting.grouped(0L, english))
    }
}
