package kz.kzsigner

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.withContext
import kz.kzsigner.core.DocStore
import kz.kzsigner.core.Kept
import kz.kzsigner.core.SavedDoc
import kz.kzsigner.core.Vault

/**
 * The kept documents (docs/documents.md), as the flows use them. The app uses [NativeShelf];
 * the JVM tests use a fake.
 */
interface Shelf {
    fun list(): List<SavedDoc>

    fun file(id: String): ByteArray?

    fun remove(id: String)

    /** Keeps [bytes] when the owner signed it: a new row, or a newer copy of one. */
    fun keep(name: String, bytes: ByteArray): Kept

    /** A meeting's PDF: the lawyer's as it goes ([finished] once it did), a signer's final copy. */
    fun keepMeeting(meeting: String, name: String, bytes: ByteArray, finished: Boolean): Kept

    /** The owner's signature [signatureId] was accepted in [meeting]: a row waiting for the final copy. */
    fun waitFor(meeting: String, signatureId: String, name: String, lawyer: String)

    /** [meeting] ended before everyone signed (null: every one, as when the app starts). */
    fun meetingClosed(meeting: String?)
}

/** The core's [DocStore], over the saved keys in [vault] (null before it is read: nothing is kept). */
class NativeShelf(private val library: DocStore, private val vault: () -> Vault?) : Shelf {
    override fun list(): List<SavedDoc> = library.list()

    override fun file(id: String): ByteArray? = library.file(id)

    override fun remove(id: String) = library.remove(id)

    override fun keep(name: String, bytes: ByteArray): Kept = vault()?.let { library.keep(it, name, bytes) } ?: Kept.NotMine

    override fun keepMeeting(meeting: String, name: String, bytes: ByteArray, finished: Boolean): Kept =
        vault()?.let { library.keepMeeting(it, meeting, name, bytes, finished) } ?: Kept.NotMine

    override fun waitFor(meeting: String, signatureId: String, name: String, lawyer: String) {
        library.waitFor(meeting, signatureId, name, lawyer)
    }

    override fun meetingClosed(meeting: String?) = library.meetingClosed(meeting)
}

/** What signing in person tells My documents. */
interface MeetingNotes {
    /** The lawyer's PDF now ([finished]: everyone signed), or a signer's final copy. */
    suspend fun meeting(meeting: String, name: String, bytes: ByteArray, finished: Boolean)

    /** The lawyer accepted this phone's signature. */
    suspend fun accepted(meeting: String, signatureId: String, name: String, lawyer: String)

    /** The lawyer left [meeting] before everyone signed. */
    suspend fun closed(meeting: String)
}

/** Nothing is noted (the tests that don't look at My documents). */
object NoNotes : MeetingNotes {
    override suspend fun meeting(meeting: String, name: String, bytes: ByteArray, finished: Boolean) = Unit

    override suspend fun accepted(meeting: String, signatureId: String, name: String, lawyer: String) = Unit

    override suspend fun closed(meeting: String) = Unit
}

/**
 * My documents: the list, and what the other flows tell it. [io] runs the core's calls (they
 * read and write files); every call keeps [docs] up to date.
 */
class MyDocuments(private val shelf: Shelf, private val io: CoroutineContext) : MeetingNotes {
    /** The kept documents, newest first; null until first read. */
    var docs by mutableStateOf<List<SavedDoc>?>(null)
        private set

    suspend fun refresh() {
        docs = withContext(io) { shelf.list() }
    }

    /** At app start: no meeting is open any more, then the list. */
    suspend fun start() {
        withContext(io) { shelf.meetingClosed(null) }
        refresh()
    }

    /** Keeps a file signed here, opened, or checked, when it has the owner's signature. */
    suspend fun keep(name: String, bytes: ByteArray): Kept {
        val k = withContext(io) { shelf.keep(name, bytes) }
        if (k !is Kept.NotMine && k !is Kept.AlreadyKept) refresh()
        return k
    }

    override suspend fun meeting(meeting: String, name: String, bytes: ByteArray, finished: Boolean) {
        withContext(io) { shelf.keepMeeting(meeting, name, bytes, finished) }
        refresh()
    }

    override suspend fun accepted(meeting: String, signatureId: String, name: String, lawyer: String) {
        withContext(io) { shelf.waitFor(meeting, signatureId, name, lawyer) }
        refresh()
    }

    override suspend fun closed(meeting: String) {
        withContext(io) { shelf.meetingClosed(meeting) }
        refresh()
    }

    suspend fun file(id: String): ByteArray? = withContext(io) { shelf.file(id) }

    suspend fun remove(id: String) {
        withContext(io) { shelf.remove(id) }
        refresh()
    }
}
