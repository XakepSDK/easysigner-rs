package kz.kzsigner

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.net.Inet4Address
import java.net.NetworkInterface
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kz.kzsigner.core.Arrival
import kz.kzsigner.core.ChipPrompt
import kz.kzsigner.core.Desk
import kz.kzsigner.core.Guest
import kz.kzsigner.core.MeetException
import kz.kzsigner.core.Meeting
import kz.kzsigner.core.Nca
import kz.kzsigner.core.Outcome
import kz.kzsigner.core.Person
import kz.kzsigner.core.Signed
import kz.kzsigner.core.Turn
import kz.kzsigner.core.Vault
import kz.kzsigner.core.Visit
import kz.kzsigner.core.Ways
import kz.kzsigner.core.dial
import kz.kzsigner.core.ways

/** A PDF the lawyer chose to sign in person. */
class Paper(val name: String, val bytes: ByteArray)

/** Where the lawyer's phone is in a meeting. */
sealed interface Desking {
    /** The QR code is up, for the next signer. */
    data object Showing : Desking

    /** A signer's phone connected: they are reading and signing. */
    data class Here(val who: Person) : Desking

    /** Their signature came: Accept or Reject. */
    class Deciding(val who: Arrival, val answer: CompletableDeferred<Boolean>) : Desking
}

/**
 * Signing in person (docs/in-person-signing.md), both sides. The lawyer's phone holds the PDF
 * and shows one QR code per signer ([start], [decide], [finish]); a signer's phone scans it
 * ([join]) and signs there ([sign]). The core does the work; this keeps what the screens show.
 * [io] runs the core's blocking calls, [main] updates the state; [addresses]: this phone's
 * addresses on its networks, for the QR code; [radios]: the ways in besides them (Wi-Fi Aware,
 * Bluetooth); [notes]: My documents, told of the document as the meeting goes.
 */
class InPersonFlow(
    private val scope: CoroutineScope,
    private val io: CoroutineContext,
    private val main: CoroutineContext,
    private val vault: () -> Vault?,
    private val nca: () -> Nca,
    private val addresses: () -> List<String> = ::localAddresses,
    private val radios: Radios = NoRadios,
    private val notes: MeetingNotes = NoNotes
) {
    // ---- the lawyer's phone ----

    /** The PDF to sign together, before the meeting starts. */
    var paper by mutableStateOf<Paper?>(null)

    var meeting by mutableStateOf<Meeting?>(null)
        private set

    /** The QR code shown now. */
    var qr by mutableStateOf<String?>(null)
        private set

    var desk by mutableStateOf<Desking>(Desking.Showing)
        private set

    /** Who signed so far, in order. */
    var signers by mutableStateOf<List<Person>>(emptyList())
        private set

    /** How the last signer's turn ended. */
    var last by mutableStateOf<Turn?>(null)
        private set

    /** Everyone signed: the finished document, which each signer now gets by scanning. */
    var finished by mutableStateOf<Signed?>(null)
        private set

    private var serving: Job? = null

    /**
     * Opens the meeting for [paper] with key [keyId] (its one prompt, or [password]), signing
     * first (with the Who signed page), and starts showing QR codes. Throws [kz.kzsigner.core.SignException].
     */
    suspend fun start(keyId: String, password: String?, prompt: ChipPrompt, lang: String) {
        val v = vault() ?: throw kz.kzsigner.core.SignException.Failed("no key vault")
        val p = paper ?: throw kz.kzsigner.core.SignException.Failed("no document")
        val m = withContext(io) { v.startMeeting(nca(), keyId, p.name, p.bytes, password, prompt, lang) }
        meeting = m
        signers = m.signers()
        note(m, false)
        serve(m)
    }

    /** Tells My documents of the meeting's PDF as it is now. */
    private suspend fun note(m: Meeting, finished: Boolean) {
        val (id, s) = withContext(io) { m.id() to m.signed() }
        notes.meeting(id, s.name, s.bytes, finished)
    }

    /** One meeting's showing of QR codes: once closed, nothing it hears changes the screens. */
    private class Round {
        @Volatile var closed = false

        /** The Accept or Reject the core waits for. */
        var pending: CompletableDeferred<Boolean>? = null

        /** Ends it; the core, if it waits for an answer, gets Reject. */
        fun close() = synchronized(this) {
            closed = true
            pending?.complete(false)
        }
    }

    private var round: Round? = null

    /** One signer after another until [close]: a new QR code for each. */
    private fun serve(m: Meeting) {
        val r = Round()
        round = r
        serving = scope.launch(main) {
            while (true) {
                val invite = withContext(io) { m.invite(addresses(), radios.hasAware, radios.hasBluetooth) }
                if (r.closed) break
                radios.host(invite) { m.arrive(it) }
                qr = invite.qr
                desk = Desking.Showing
                val turn = withContext(io) { m.wait(DeskScreen(r)) }
                if (turn is Turn.Stopped || r.closed) break
                last = turn
                signers = withContext(io) { m.signers() }
                if (turn is Turn.Signed) note(m, false)
            }
        }.also {
            it.invokeOnCompletion {
                r.close()
                scope.launch(main) { if (round == null || round === r) radios.unhost() }
            }
        }
    }

    /** The core's calls about the signer at the phone; they come on its thread. */
    private inner class DeskScreen(private val r: Round) : Desk {
        override fun arrived(who: Person) {
            scope.launch(main) { if (!r.closed) desk = Desking.Here(who) }
        }

        override fun decide(who: Arrival): Boolean {
            val answer = CompletableDeferred<Boolean>()
            synchronized(r) {
                if (r.closed) return false
                r.pending = answer
            }
            scope.launch(main) { if (!r.closed) desk = Desking.Deciding(who, answer) }
            return runBlocking { answer.await() }
        }
    }

    /** The lawyer's Accept or Reject. */
    fun decide(accept: Boolean) {
        (desk as? Desking.Deciding)?.answer?.complete(accept)
    }

    /** Everyone signed: the document gets NCA's archive timestamp. Throws SignException. */
    suspend fun finish(): Signed {
        val m = meeting ?: throw kz.kzsigner.core.SignException.Failed("no meeting")
        val s = withContext(io) { m.finish() }
        finished = s
        last = null
        notes.meeting(withContext(io) { m.id() }, s.name, s.bytes, true)
        return s
    }

    /** Leaves the meeting: a signer at the phone is cut off, nothing more is signed. */
    fun close() {
        val left = meeting.takeIf { finished == null }
        if (left != null) scope.launch(main) { notes.closed(withContext(io) { left.id() }) }
        round?.close()
        round = null
        radios.unhost()
        meeting?.stop()
        serving?.cancel()
        serving = null
        meeting = null
        paper = null
        qr = null
        signers = emptyList()
        last = null
        finished = null
        desk = Desking.Showing
    }

    // ---- a signer's phone ----

    private suspend fun connect(code: String, w: Ways) = connectWith(radios, code, w)

    /** The visit to the lawyer's phone, once connected. */
    var guest by mutableStateOf<Guest?>(null)
        private set

    var visit by mutableStateOf<Visit?>(null)
        private set

    /** How this phone reached the lawyer's, once it did. */
    var via by mutableStateOf<Way?>(null)
        private set

    /** Over Bluetooth, bytes of the document received so far (it is slow there). */
    var progress by mutableStateOf<Long?>(null)
        private set

    private var dialed: Dialed? = null

    /** The document to sign, read before signing. */
    var reading by mutableStateOf<kz.kzsigner.core.Reading?>(null)
        private set

    /** How signing ended: accepted or not. */
    var outcome by mutableStateOf<Outcome?>(null)
        private set

    /** The lawyer, and the document's name, from the request (for the screens after it). */
    var host by mutableStateOf<String?>(null)
        private set
    var title by mutableStateOf<String?>(null)
        private set

    /** The documents' titles by meeting, for the final copy's name when scanning again. */
    private val titles = mutableMapOf<String, String>()

    /**
     * Connects to the phone that showed [code] and shows its request, as key [keyId]. [online]:
     * this phone has internet. Throws [MeetException].
     */
    suspend fun join(keyId: String, code: String, online: Boolean) {
        val v = vault() ?: throw MeetException.Failed("no key vault")
        leave()
        val mine = visits
        val w = withContext(io) { ways(code) }
        val d = connect(code, w)
        if (mine != visits) {
            d.release()
            return
        }
        dialed = d
        via = d.way
        val (g, what, r) = try {
            coroutineScope {
                val watch = if (d.way == Way.BLUETOOTH) {
                    launch(main) {
                        while (true) {
                            if (mine == visits) progress = d.connection.receivedBytes()?.toLong()
                            delay(300)
                        }
                    }
                } else {
                    null
                }
                try {
                    val g = withContext(io) { v.visit(nca(), keyId, code, online, d.connection) }
                    val what = g.visit()
                    val r = if (what is Visit.Sign) withContext(io) { g.read() } else null
                    Triple(g, what, r)
                } finally {
                    watch?.cancel()
                }
            }
        } catch (e: Exception) {
            if (mine == visits) leave() else d.release()
            throw e
        }
        if (mine != visits) {
            // left (or scanned again) meanwhile
            g.cancel()
            d.release()
            return
        }
        progress = null
        if (what is Visit.Sign) {
            host = what.lawyer
            title = what.title
            reading = r
        }
        guest = g
        visit = what
        if (what is Visit.Signed) {
            what.document?.let { notes.meeting(what.meeting, signedPdfName(titles[what.meeting] ?: ""), it, true) }
        }
    }

    /** Signs the request and waits for the lawyer's answer. Throws SignException. */
    suspend fun sign(password: String?, prompt: ChipPrompt, lang: String): Outcome {
        val v = vault() ?: throw kz.kzsigner.core.SignException.Failed("no key vault")
        val g = guest ?: throw kz.kzsigner.core.SignException.Failed("not connected")
        val mine = visits
        val o = withContext(io) { v.signVisit(g, password, prompt, lang) }
        if (o.accepted) {
            titles[o.meeting] = title ?: ""
            notes.accepted(o.meeting, o.signatureId, signedPdfName(title ?: ""), host ?: "")
        }
        if (mine == visits) outcome = o
        return o
    }

    /** Counts visits, so that a late answer from one that ended is dropped. */
    private var visits = 0

    /** The code the camera read, for the signer's screen to connect with. */
    var scanned by mutableStateOf<String?>(null)

    /** Says no, or puts the visit away. Doesn't wait (the connection is cut). */
    fun leave() {
        visits++
        guest?.cancel()
        guest = null
        dialed?.release()
        dialed = null
        via = null
        progress = null
        visit = null
        reading = null
        outcome = null
    }
}

/** "Dogovor.pdf" → "Dogovor-signed.pdf", as the core names a signed PDF ("" → "document-signed.pdf"). */
fun signedPdfName(title: String): String {
    val stem = if (title.lastIndexOf('.') > 0) title.substringBeforeLast('.') else title
    return stem.ifEmpty { "document" } + "-signed.pdf"
}

/** How long the network and Wi-Fi Aware may take before Bluetooth is tried. */
private const val FAST_MS = 6_000L

/** How long finding and connecting to the lawyer's phone over Bluetooth may take. */
private const val BLUETOOTH_MS = 20_000L

/**
 * Connects to the phone that showed [code]: over the network and Wi-Fi Aware at once (the first
 * to connect), else over Bluetooth. Throws [MeetException.Unreachable].
 */
private suspend fun connectWith(radios: Radios, code: String, w: Ways): Dialed {
    val fast = buildList<suspend () -> Dialed> {
        if (w.tcp) add { dialDetached(code) }
        val a = w.aware
        if (a != null && radios.hasAware) add { radios.aware(a) }
    }
    firstOf(fast, FAST_MS)?.let { return it }
    val b = w.ble
    if (b != null && radios.hasBluetooth) firstOf(listOf { radios.bluetooth(b) }, BLUETOOTH_MS)?.let { return it }
    throw MeetException.Unreachable()
}

/**
 * [dial] on a thread of its own: it blocks for seconds and can't be interrupted, so a caller
 * that stops waiting goes on at once, and a connection that comes after is cut.
 */
@OptIn(ExperimentalCoroutinesApi::class)
private suspend fun dialDetached(code: String): Dialed {
    val result = CompletableDeferred<Dialed>()
    Thread {
        try {
            val d = Dialed(dial(code), Way.WIFI)
            if (!result.complete(d)) d.release()
        } catch (e: Exception) {
            result.completeExceptionally(e)
        }
    }.start()
    try {
        return result.await()
    } catch (e: CancellationException) {
        // it may have come just now
        if (!result.completeExceptionally(e) && !result.isCancelled) runCatching { result.getCompleted().release() }
        throw e
    }
}

/**
 * Runs [attempts] at once: the first to connect, within [ms]; the others are cut (also one that
 * connects later). Null when none did.
 */
suspend fun firstOf(attempts: List<suspend () -> Dialed>, ms: Long): Dialed? = coroutineScope {
    if (attempts.isEmpty()) return@coroutineScope null
    val results = Channel<Dialed?>(Channel.UNLIMITED)
    val jobs = attempts.map { a ->
        launch {
            val d = try {
                a()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                null
            }
            if (results.trySend(d).isFailure) d?.release()
        }
    }
    val winner = withTimeoutOrNull(ms) {
        var w: Dialed? = null
        for (i in attempts.indices) {
            w = results.receive() ?: continue
            break
        }
        w
    }
    results.close()
    jobs.forEach { it.cancel() }
    while (true) {
        val r = results.tryReceive()
        if (!r.isSuccess) break
        r.getOrNull()?.let { if (it !== winner) it.release() }
    }
    winner
}

/** This phone's IPv4 addresses on its Wi-Fi and hotspot networks (not mobile data). */
fun localAddresses(): List<String> = try {
    NetworkInterface.getNetworkInterfaces().toList()
        .filter { it.isUp && !it.isLoopback }
        .flatMap { it.inetAddresses.toList() }
        .filterIsInstance<Inet4Address>()
        .filter { it.isSiteLocalAddress }
        .map { it.hostAddress.orEmpty() }
        .filter { it.isNotEmpty() }
        .distinct()
} catch (e: Exception) {
    emptyList()
}
