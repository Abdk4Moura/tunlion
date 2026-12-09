package com.tunlion.android

import java.time.ZoneOffset
import java.time.ZonedDateTime
import org.junit.Assert.assertEquals
import org.junit.Test

class WordsTest {
    private val utc = ZoneOffset.UTC
    private val now = ZonedDateTime.of(2026, 12, 9, 12, 0, 0, 0, utc)

    @Test fun timesAreLocalAnd24Hour() {
        assertEquals("15:35", whenWords(now.withHour(15).withMinute(35).toEpochSecond(), utc, now))
        assertEquals("Thu 10 Dec 15:35", whenWords(now.plusDays(1).withHour(15).withMinute(35).toEpochSecond(), utc, now))
        assertEquals("Tue 1 Jan 2030 00:00", whenWords(1_893_456_000L, utc, now))
    }

    @Test fun spansAreWords() {
        assertEquals("1 day", spanWords(86_400))
        assertEquals("7 days", spanWords(7 * 86_400))
        assertEquals("3 hours", spanWords(3 * 3_600))
        assertEquals("1 minute", spanWords(60))
        assertEquals("2 days", spanWords(86_401))
        assertEquals("30 seconds", spanWords(30))
    }
}
