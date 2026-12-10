package com.tunlion.android

import java.time.Instant
import java.time.ZoneId
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.util.Locale

/**
 * Times as the CLI writes them (standard W7): local, 24-hour, no zone.
 * `15:35` today, `Thu 10 Dec 15:35` another day, the year only when it is
 * not this year.
 */
internal fun whenWords(epochSeconds: Long, zone: ZoneId = ZoneId.systemDefault(),
    now: ZonedDateTime = ZonedDateTime.now(zone)): String {
    val at = Instant.ofEpochSecond(epochSeconds).atZone(zone)
    val pattern = when {
        at.toLocalDate() == now.toLocalDate() -> "HH:mm"
        at.year == now.year -> "EEE d MMM HH:mm"
        else -> "EEE d MMM yyyy HH:mm"
    }
    return at.format(DateTimeFormatter.ofPattern(pattern, Locale.UK))
}

/** A span in words (W7): `1 day`, `3 hours`, `45 minutes`, never `86400 seconds`. */
internal fun spanWords(seconds: Long): String {
    fun n(count: Long, one: String) = if (count == 1L) "1 $one" else "$count ${one}s"
    return when {
        seconds >= 86_400 && seconds % 86_400 == 0L -> n(seconds / 86_400, "day")
        seconds >= 3_600 && seconds % 3_600 == 0L -> n(seconds / 3_600, "hour")
        seconds >= 60 && seconds % 60 == 0L -> n(seconds / 60, "minute")
        seconds >= 86_400 -> n((seconds + 86_399) / 86_400, "day")
        seconds >= 3_600 -> n((seconds + 3_599) / 3_600, "hour")
        seconds >= 60 -> n((seconds + 59) / 60, "minute")
        else -> n(seconds, "second")
    }
}
