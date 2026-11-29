package kz.kzsigner.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import kz.kzsigner.MyDocuments
import kz.kzsigner.R
import kz.kzsigner.core.DocStatus
import kz.kzsigner.core.SavedDoc

/** How many signers a row names before "+N". */
private const val NAMED = 3

/**
 * My documents (docs/documents.md): every document signed with a saved key, newest first. A
 * row with its file opens on the Check screens ([onOpen]); one waiting for the final copy
 * explains, and offers to scan the lawyer's QR code again ([onScan]).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DocumentsScreen(documents: MyDocuments, onBack: () -> Unit, onOpen: (SavedDoc) -> Unit, onScan: () -> Unit) {
    LaunchedEffect(Unit) { documents.refresh() }
    val scope = rememberCoroutineScope()
    var waiting by remember { mutableStateOf<SavedDoc?>(null) }
    val docs = documents.docs.orEmpty()

    Screen(onBack) {
        Title(stringResource(R.string.home_documents))
        if (documents.docs != null && docs.isEmpty()) Body(stringResource(R.string.documents_empty))
        for (d in docs) {
            DocumentRow(d) { if (d.hasFile) onOpen(d) else waiting = d }
        }
    }

    val w = waiting
    if (w != null) {
        val sheet = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        val close: () -> Unit = {
            scope.launch {
                sheet.hide()
                waiting = null
            }
        }
        ModalBottomSheet(onDismissRequest = { waiting = null }, sheetState = sheet, containerColor = MaterialTheme.colorScheme.surface) {
            Column(Modifier.padding(horizontal = 20.dp).padding(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                Text(w.name, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                Body(stringResource(R.string.visit_accepted_body, displayName(w.lawyer.orEmpty())))
                MainButton(stringResource(R.string.scan_again), {
                    waiting = null
                    onScan()
                })
                TextButton(
                    onClick = {
                        scope.launch {
                            documents.remove(w.id)
                            close()
                        }
                    },
                    shape = RoundedCornerShape(8.dp)
                ) {
                    Text(stringResource(R.string.remove_document), color = MaterialTheme.colorScheme.error)
                }
            }
        }
    }
}

@Composable
private fun DocumentRow(d: SavedDoc, onClick: () -> Unit) {
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        color = MaterialTheme.colorScheme.background,
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(Modifier.padding(16.dp), horizontalArrangement = Arrangement.spacedBy(14.dp)) {
            Icon(
                painterResource(R.drawable.ic_file),
                null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.padding(top = 2.dp).size(24.dp)
            )
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    d.name,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                d.mySignedMs?.let { Small(stringResource(R.string.documents_signed_on, longDate(it))) }
                if (d.signers.isNotEmpty()) {
                    val names = d.signers.take(NAMED).joinToString(", ") { shortName(it.name) }
                    val more = d.signers.size - NAMED
                    Small(if (more > 0) names + " " + stringResource(R.string.documents_more, more) else names)
                }
                Status(d.status)
            }
        }
    }
}

/** The row's status, when there is more to say than who signed. */
@Composable
private fun Status(s: DocStatus) {
    val n = LocalNotices.current
    val (text, icon, color) = when (s) {
        DocStatus.SIGNED -> return
        DocStatus.IN_PERSON -> Triple(R.string.status_in_person, R.drawable.ic_pen, MaterialTheme.colorScheme.primary)
        DocStatus.WAITING -> Triple(R.string.status_waiting, R.drawable.ic_clock, n.warnTitle)
        DocStatus.EVERYONE -> Triple(R.string.status_everyone, R.drawable.ic_check, n.good)
    }
    StatusLine(stringResource(text), icon, color)
}

@Composable
private fun StatusLine(text: String, icon: Int, color: Color) {
    Row(
        Modifier.padding(top = 2.dp),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(painterResource(icon), null, tint = color, modifier = Modifier.size(16.dp))
        Text(text, color = color, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
    }
}

/** "ИВАНОВ АЛИБЕК" → "Иванов А.": a row names several people. */
fun shortName(name: String): String {
    val w = displayName(name).split(' ').filter { it.isNotEmpty() }
    return when {
        w.size >= 2 -> w[0] + " " + w[1].first() + "."
        else -> w.firstOrNull() ?: name
    }
}
