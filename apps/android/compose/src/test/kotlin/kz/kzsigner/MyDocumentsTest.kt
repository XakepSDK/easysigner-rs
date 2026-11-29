package kz.kzsigner

import kotlin.coroutines.EmptyCoroutineContext
import kotlinx.coroutines.runBlocking
import kz.kzsigner.core.DocStatus
import kz.kzsigner.core.Kept
import kz.kzsigner.core.SavedDoc
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** The core's DocStore, played from memory: a row per name; "mine" in the name makes it the owner's. */
private class FakeShelf : Shelf {
    val rows = linkedMapOf<String, Pair<SavedDoc, ByteArray?>>()
    var lists = 0

    private fun row(id: String, name: String, status: DocStatus, bytes: ByteArray?) {
        rows[id] = SavedDoc(id, name, status, emptyList(), 1L, 2L, null, bytes != null) to bytes
    }

    override fun list(): List<SavedDoc> {
        lists++
        return rows.values.map { it.first }.reversed()
    }

    override fun file(id: String): ByteArray? = rows[id]?.second

    override fun remove(id: String) {
        rows.remove(id)
    }

    override fun keep(name: String, bytes: ByteArray): Kept {
        if (!name.contains("mine")) return Kept.NotMine
        val had = rows[name]
        if (had != null && (had.second?.size ?: 0) >= bytes.size) return Kept.AlreadyKept(name)
        row(name, name, DocStatus.SIGNED, bytes)
        return if (had == null) Kept.Added(name) else Kept.Newer(name)
    }

    override fun keepMeeting(meeting: String, name: String, bytes: ByteArray, finished: Boolean): Kept {
        row(meeting, name, if (finished) DocStatus.EVERYONE else DocStatus.IN_PERSON, bytes)
        return Kept.Newer(meeting)
    }

    override fun waitFor(meeting: String, signatureId: String, name: String, lawyer: String) {
        row(meeting, name, DocStatus.WAITING, null)
    }

    override fun meetingClosed(meeting: String?) {
        for ((id, r) in rows.toList()) {
            if ((meeting == null || id == meeting) && r.first.status == DocStatus.IN_PERSON) {
                rows[id] = r.first.copy(status = DocStatus.SIGNED) to r.second
            }
        }
    }
}

class MyDocumentsTest {
    @Test
    fun theListFollowsWhatIsKept() = runBlocking {
        val shelf = FakeShelf()
        val d = MyDocuments(shelf, EmptyCoroutineContext)
        assertNull("not read yet", d.docs)
        d.refresh()
        assertEquals(emptyList<SavedDoc>(), d.docs)

        assertEquals(Kept.NotMine, d.keep("theirs.pdf", byteArrayOf(1)))
        assertEquals(Kept.Added("mine.pdf"), d.keep("mine.pdf", byteArrayOf(1)))
        assertEquals(listOf("mine.pdf"), d.docs?.map { it.name })
        val read = shelf.lists
        assertEquals(Kept.AlreadyKept("mine.pdf"), d.keep("mine.pdf", byteArrayOf(1)))
        assertEquals("nothing new: the list isn't read again", read, shelf.lists)
        assertEquals(Kept.Newer("mine.pdf"), d.keep("mine.pdf", byteArrayOf(1, 2)))
        assertArrayEquals(byteArrayOf(1, 2), d.file("mine.pdf"))

        d.remove("mine.pdf")
        assertEquals(emptyList<SavedDoc>(), d.docs)
        assertNull(d.file("mine.pdf"))
    }

    @Test
    fun inPersonRows() = runBlocking {
        val d = MyDocuments(FakeShelf(), EmptyCoroutineContext)
        d.accepted("m1", "sig", "Dogovor-signed.pdf", "ALICE")
        assertEquals(DocStatus.WAITING, d.docs?.single()?.status)
        d.meeting("m1", "Dogovor-signed.pdf", byteArrayOf(3), true)
        assertEquals(DocStatus.EVERYONE, d.docs?.single()?.status)
        d.meeting("m2", "Akt-signed.pdf", byteArrayOf(4), false)
        assertEquals(listOf(DocStatus.IN_PERSON, DocStatus.EVERYONE), d.docs?.map { it.status })
        d.closed("m2")
        assertEquals(listOf(DocStatus.SIGNED, DocStatus.EVERYONE), d.docs?.map { it.status })
        d.meeting("m3", "Akt-signed.pdf", byteArrayOf(5), false)
        d.start()
        assertEquals("the app started again: no meeting is open", 0, d.docs?.count { it.status == DocStatus.IN_PERSON })
    }

    @Test
    fun signedNamesAsTheCoreGivesThem() {
        assertEquals("Dogovor-signed.pdf", signedPdfName("Dogovor.pdf"))
        assertEquals("a.b-signed.pdf", signedPdfName("a.b.PDF"))
        assertEquals("Dogovor-signed.pdf", signedPdfName("Dogovor"))
        assertEquals(".pdf-signed.pdf", signedPdfName(".pdf"))
        assertEquals("document-signed.pdf", signedPdfName(""))
    }
}
