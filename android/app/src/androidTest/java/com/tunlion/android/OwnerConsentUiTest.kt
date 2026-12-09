package com.tunlion.android

import androidx.compose.foundation.layout.Column
import androidx.compose.runtime.*
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

/** The joiner's consent screen: the core's question, default No, and the answer it sends. */
class OwnerConsentUiTest {
    @get:Rule val compose = createComposeRule()

    private val coreQuestion = "The invitation says its owner is \"Ada\" (owner key 1a2b3c4d). " +
        "Joining as one of its devices gives that owner full control of this device. Continue? [y/N]:"
    private val shown = "The invitation says its owner is \"Ada\" (owner key 1a2b3c4d). " +
        "Joining as one of its devices gives that owner full control of this device. Continue?"

    /** Mirrors TunlionApp's wiring: the answer goes to the core, its receipt picks the outcome. */
    private fun open(answer: (Boolean) -> CoreOwnerAnswer, answers: MutableList<Boolean>) {
        compose.setContent {
            TunlionTheme {
                var question by remember { mutableStateOf<String?>(coreQuestion) }
                var outcome by remember { mutableStateOf<ConsentOutcome?>(null) }
                Column {
                    OwnerConsentScreen(question, outcome, busy = false, onAnswer = { yes ->
                        answers += yes
                        outcome = when (val receipt = answer(yes)) {
                            is CoreOwnerAnswer.Answered -> when {
                                !yes -> ConsentOutcome.DECLINED
                                receipt.recorded -> ConsentOutcome.ACCEPTED
                                else -> ConsentOutcome.NOT_WAITING
                            }
                            is CoreOwnerAnswer.Failed -> ConsentOutcome.FAILED
                        }
                        if (outcome != ConsentOutcome.FAILED) question = null
                    }, onDone = {})
                }
            }
        }
    }

    @Test fun showsTheCoreQuestionWithoutTheTerminalLegend() {
        val answers = mutableListOf<Boolean>()
        open({ CoreOwnerAnswer.Answered(it) }, answers)
        compose.onNodeWithTag("consent-question").assertTextEquals(shown)
        compose.onNodeWithText("[y/N]", substring = true).assertDoesNotExist()
        compose.onNodeWithText(ConsentStrings.HINT).assertExists()
        assertEquals(emptyList<Boolean>(), answers)
    }

    @Test fun noIsTheFirstButtonAndSendsNo() {
        val answers = mutableListOf<Boolean>()
        open({ CoreOwnerAnswer.Answered(false) }, answers)
        val buttons = compose.onAllNodes(hasClickAction())
        buttons[0].assertTextEquals(ConsentStrings.NO)
        buttons[1].assertTextEquals(ConsentStrings.YES)
        compose.onNodeWithContentDescription(ConsentStrings.NO_SPOKEN).performClick()
        compose.onNodeWithTag("consent-outcome").assertTextEquals(ConsentStrings.DECLINED)
        assertEquals(listOf(false), answers)
    }

    @Test fun onlyYesSendsYes() {
        val answers = mutableListOf<Boolean>()
        open({ CoreOwnerAnswer.Answered(it) }, answers)
        compose.onNodeWithContentDescription(ConsentStrings.YES_SPOKEN).performClick()
        compose.onNodeWithTag("consent-outcome").assertTextEquals(ConsentStrings.ACCEPTED)
        assertEquals(listOf(true), answers)
    }

    @Test fun aYesTheCoreDidNotRecordIsNotShownAsRecorded() {
        val answers = mutableListOf<Boolean>()
        open({ CoreOwnerAnswer.Answered(false) }, answers)
        compose.onNodeWithContentDescription(ConsentStrings.YES_SPOKEN).performClick()
        compose.onNodeWithTag("consent-outcome").assertTextEquals(ConsentStrings.NOT_WAITING)
    }

    @Test fun aFailedAnswerKeepsTheQuestionAndBothButtons() {
        val answers = mutableListOf<Boolean>()
        open({ CoreOwnerAnswer.Failed(CoreResult.Failure(CoreErrorKind.LOCAL_RESOURCE, "disk full")) }, answers)
        compose.onNodeWithContentDescription(ConsentStrings.YES_SPOKEN).performClick()
        compose.onNodeWithText(ConsentStrings.FAILED).assertExists()
        compose.onNodeWithTag("consent-question").assertExists()
        compose.onNodeWithContentDescription(ConsentStrings.NO_SPOKEN).assertIsEnabled()
        compose.onNodeWithContentDescription(ConsentStrings.YES_SPOKEN).assertIsEnabled()
    }
}
