package com.tunlion.android

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Every string the owner consent screen shows. One place, so a test can
 * compare them with the design spec word for word.
 */
internal object ConsentStrings {
    const val TITLE = "Confirm the owner"
    const val HINT = "If you're not sure, choose No: that owner can still grant this phone access, but never controls it."
    const val NO = "No"
    const val YES = "Yes, continue"
    const val NO_SPOKEN = "No: this phone stays outside that owner's mesh"
    const val YES_SPOKEN = "Yes: that owner gets full control of this phone"
    const val ACCEPTED = "Yes recorded. This phone takes that owner's mesh once they confirm it with their owner key."
    const val DECLINED = "No recorded. This phone stays outside that owner's mesh: they can still grant it access, but never control it."
    const val NOT_WAITING = "Nothing was recorded: the question is no longer waiting. This phone stays outside that owner's mesh."
    const val ALREADY = "Yes was already recorded, so this answer changed nothing. This phone takes that owner's mesh once they confirm it with their owner key."
    const val FAILED = "Couldn't record your answer, so nothing was recorded. This phone stays outside that owner's mesh until you choose Yes."
    const val NOTHING = "Nothing is waiting for your answer."
    const val DONE = "Done"
}

/** Where the consent screen is. `FAILED` keeps the question and both buttons. */
enum class ConsentOutcome { ACCEPTED, ALREADY, DECLINED, NOT_WAITING, FAILED }

private val TERMINAL_PROMPT = Regex("""\s*\[y/N\]:?\s*$""")

/**
 * The core's question, word for word. The core returns it without a key
 * legend; a trailing `[y/N]:` from an older core is still dropped, since on
 * this screen the two buttons are the answer and No is the default.
 */
internal fun consentQuestionText(core: String): String = core.trim().replace(TERMINAL_PROMPT, "").trim()

/** The one true result line for what the core says an answer did. */
internal fun consentOutcomeOf(outcome: CoreOwnerOutcome) = when (outcome) {
    CoreOwnerOutcome.RECORDED -> ConsentOutcome.ACCEPTED
    CoreOwnerOutcome.ALREADY_RECORDED -> ConsentOutcome.ALREADY
    CoreOwnerOutcome.DECLINED -> ConsentOutcome.DECLINED
    CoreOwnerOutcome.NOTHING_WAITING -> ConsentOutcome.NOT_WAITING
}

/**
 * The joiner's consent for a signed own-device invitation. Default No: only
 * the Yes button records anything; Back answers No (see TunlionApp).
 */
@Composable
internal fun OwnerConsentScreen(question: String?, outcome: ConsentOutcome?, busy: Boolean,
    onAnswer: (Boolean) -> Unit, onDone: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val answered = outcome != null && outcome != ConsentOutcome.FAILED
    if (question == null || answered) {
        val line = when (outcome) {
            ConsentOutcome.ACCEPTED -> ConsentStrings.ACCEPTED
            ConsentOutcome.DECLINED -> ConsentStrings.DECLINED
            ConsentOutcome.NOT_WAITING -> ConsentStrings.NOT_WAITING
            ConsentOutcome.ALREADY -> ConsentStrings.ALREADY
            else -> ConsentStrings.NOTHING
        }
        Text(line, style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier.testTag("consent-outcome").semantics { liveRegion = LiveRegionMode.Polite })
        PrimaryButton(ConsentStrings.DONE, onClick = onDone)
        return
    }
    // Yes gives an owner full control: no other app may draw over this question or pass a tap to it.
    GuardWindowWhileShown()
    Text(consentQuestionText(question), fontSize = 18.sp, lineHeight = 26.sp, fontWeight = FontWeight.Medium,
        modifier = Modifier.testTag("consent-question").semantics { heading() })
    SecondaryText(ConsentStrings.HINT)
    if (outcome == ConsentOutcome.FAILED) Text(ConsentStrings.FAILED, color = colors.error,
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    Column(Modifier.dropObscured(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        // No is the default: the filled button, first in reading and focus order.
        PrimaryButton(ConsentStrings.NO, busy, spoken = ConsentStrings.NO_SPOKEN) { onAnswer(false) }
        OutlinedButton(onClick = { onAnswer(true) }, enabled = !busy,
            modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp)
                .semantics { contentDescription = ConsentStrings.YES_SPOKEN },
            shape = RoundedCornerShape(7.dp), border = BorderStroke(1.dp, colors.outline)) {
            Text(ConsentStrings.YES, color = colors.onBackground)
        }
    }
}
