package kz.kzsigner

import android.graphics.Bitmap
import android.os.Looper
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.io.File
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import kz.kzsigner.core.Chip
import kz.kzsigner.core.ChipCaps
import kz.kzsigner.core.ChipPrompt
import kz.kzsigner.core.ChipSecurity
import kz.kzsigner.core.ChipUnlock
import kz.kzsigner.core.DocStatus
import kz.kzsigner.core.DocStore
import kz.kzsigner.core.KeyInfo
import kz.kzsigner.core.Nca
import kz.kzsigner.core.Vault
import kz.kzsigner.core.Visit
import kz.kzsigner.ui.DocumentsScreen
import kz.kzsigner.ui.KzsignerTheme
import kz.kzsigner.ui.MeetScreen
import kz.kzsigner.ui.VisitScreen
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** The phone's chip, in software: AES-GCM keys in memory. */
private class Chip2 : Chip {
    private val keys = mutableMapOf<String, SecretKey>()

    override fun capabilities() = ChipCaps(screenLock = true, biometric = true, hardware = true)

    override fun create(name: String, unlock: ChipUnlock): ChipSecurity {
        keys[name] = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        return ChipSecurity.PROTECTED
    }

    override fun seal(name: String, plain: ByteArray, aad: ByteArray, prompt: ChipPrompt): ByteArray {
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, keys.getValue(name), GCMParameterSpec(128, iv))
        c.updateAAD(aad)
        return iv + c.doFinal(plain)
    }

    override fun open(name: String, sealed: ByteArray, aad: ByteArray, prompt: ChipPrompt): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, keys.getValue(name), GCMParameterSpec(128, sealed, 0, 12))
        c.updateAAD(aad)
        return c.doFinal(sealed, 12, sealed.size - 12)
    }

    override fun delete(name: String) {
        keys.remove(name)
    }

    override fun problem(): String? = null
}

/**
 * My documents on two phones (docs/documents.md), the real flow: the core built for this
 * machine, signing in person over TCP on 127.0.0.1, and the fake NCA servers (started by
 * scripts/screenshots.sh). Each phone keeps its documents in a folder of its own. Saves one PNG
 * per step into -Pkzsigner.screenshots.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "w860dp-h900dp-xhdpi")
class DocumentsScreenshots {
    @get:Rule
    val compose = createComposeRule()

    private val out = File(System.getProperty("kzsigner.screenshots")!!).also { it.mkdirs() }
    private val testdata = File(System.getProperty("kzsigner.testdata")!!)
    private val cas = File(testdata, "../apps/android/compose/src/uitest/assets/testca").listFiles()!!.map { it.readBytes() }
    private val nca = Nca.forTests("http://127.0.0.1:18080/", "http://127.0.0.1:18081/", cas)

    private class Phone(val vault: Vault, val key: KeyInfo, val documents: MyDocuments)

    /** A phone with one key (testdata/inperson) and an empty My documents. */
    private fun phone(name: String): Phone {
        val dir = File(System.getProperty("java.io.tmpdir"), "kzsigner-docs-$name-${System.nanoTime()}").also { it.mkdirs() }
        val v = Vault(File(dir, "keys.kzs").path, Chip2())
        v.addKey(nca, File(testdata, "inperson/$name.p12").readBytes(), "", ChipPrompt("", "", ""))
        val docs = MyDocuments(NativeShelf(DocStore(File(dir, "documents").path)) { v }, Dispatchers.IO)
        return Phone(v, v.keys().keys.first(), docs)
    }

    @Composable
    private fun Frame(label: String, content: @Composable () -> Unit) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                label,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                color = Color(0xFF5A6270),
                modifier = Modifier.padding(bottom = 8.dp)
            )
            Box(
                Modifier.size(390.dp, 820.dp)
                    .clip(RoundedCornerShape(28.dp))
                    .border(2.dp, Color(0xFFCDD2DA), RoundedCornerShape(28.dp))
            ) { content() }
        }
    }

    private fun shot(name: String) {
        compose.waitForIdle()
        val b = compose.onRoot().captureToImage().asAndroidBitmap()
        File(out, "$name.png").outputStream().use { b.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    private fun waitFor(what: () -> Boolean) {
        val end = System.currentTimeMillis() + 30_000
        while (true) {
            shadowOf(Looper.getMainLooper()).idle()
            compose.waitForIdle()
            if (what()) return
            if (System.currentTimeMillis() > end) {
                shot("docs-failed")
                throw AssertionError("timed out")
            }
            Thread.sleep(50)
        }
    }

    @Test
    fun twoPhones() {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
        val lawyer = phone("lawyer")
        val signer = phone("signer")
        val here = { listOf("127.0.0.1") }
        val meet = InPersonFlow(scope, Dispatchers.IO, Dispatchers.Main, { lawyer.vault }, { nca }, here, notes = lawyer.documents)
        val visit = InPersonFlow(scope, Dispatchers.IO, Dispatchers.Main, { signer.vault }, { nca }, here, notes = signer.documents)
        meet.paper = Paper("Lease-agreement.pdf", File(testdata, "pdf/plain.pdf").readBytes())

        // before: the signer signed an invoice on their own, and the lawyer signed it after them
        val prompt = ChipPrompt("", "", "")
        val signs = { p: Phone, name: String, bytes: ByteArray ->
            val f = SignFlow(NativeDocuments { nca }, Dispatchers.IO, { n, b -> p.documents.keep(n, b) }) { NativeKeys(p.vault) { nca } }
            runBlocking {
                f.open(name, bytes)
                f.sign(p.key.id, null, prompt, "en")
            }
        }
        val invoice = signs(signer, "Invoice-0425.pdf", File(testdata, "pdf/plain.pdf").readBytes())

        var screen by mutableStateOf("meet")
        compose.setContent {
            KzsignerTheme {
                Row(
                    Modifier.fillMaxSize().background(Color(0xFFF3F5F8)).padding(20.dp),
                    horizontalArrangement = Arrangement.spacedBy(20.dp)
                ) {
                    Frame("Lawyer's phone") {
                        if (screen == "meet") {
                            MeetScreen(lawyer.key, { true }, meet, {}, {})
                        } else {
                            DocumentsScreen(lawyer.documents, {}, {}, {})
                        }
                    }
                    Frame("Signer's phone") {
                        if (screen == "meet") {
                            VisitScreen(signer.key, { true }, visit, {}, {}, { visit.scanned = meet.qr })
                        } else {
                            DocumentsScreen(signer.documents, {}, {}, {})
                        }
                    }
                }
            }
        }

        // a meeting: the lawyer signs first, the signer scans, signs, is accepted
        compose.onNodeWithText("Sign and show the QR code").performClick()
        waitFor { meet.qr != null }
        compose.onNodeWithText("Open the camera").performClick()
        waitFor { visit.visit is Visit.Sign && visit.reading != null }
        compose.onNodeWithText("Sign").performClick()
        waitFor { meet.desk is Desking.Deciding }
        compose.onNodeWithText("Accept").performClick()
        waitFor { visit.outcome?.accepted == true && meet.signers.size == 2 }

        // 1. the lists while the meeting is open: the lawyer's says so, the signer's waits
        screen = "documents"
        waitFor {
            lawyer.documents.docs?.firstOrNull()?.status == DocStatus.IN_PERSON &&
                signer.documents.docs?.firstOrNull()?.status == DocStatus.WAITING
        }
        shot("docs-1-meeting-open")

        screen = "meet"
        compose.waitForIdle()

        // the lawyer finishes; the signer scans again and gets the final copy
        compose.onNodeWithText("Everyone signed: finish").performClick()
        waitFor { meet.finished != null }
        compose.onNodeWithText("Scan again").performClick()
        waitFor { (visit.visit as? Visit.Signed)?.document != null }

        // the lawyer signs the invoice the signer sent; it comes back and the signer opens it
        val both = signs(lawyer, invoice.name, invoice.bytes)
        runBlocking { signer.documents.keep("Invoice-0425-signed (1).pdf", both.bytes) }

        // 2. everyone's signatures, on both phones
        screen = "documents"
        waitFor {
            lawyer.documents.docs?.any { it.status == DocStatus.EVERYONE } == true &&
                signer.documents.docs?.any { it.status == DocStatus.EVERYONE } == true &&
                signer.documents.docs?.any { it.signers.size == 2 && it.status == DocStatus.SIGNED } == true
        }
        shot("docs-2-everyone-signed")

        runBlocking {
            meet.close()
            visit.leave()
        }
    }

    /** A phone that signed nothing yet. */
    @Test
    fun empty() {
        val p = phone("signer")
        compose.setContent {
            KzsignerTheme {
                Row(Modifier.fillMaxSize().background(Color(0xFFF3F5F8)).padding(20.dp)) {
                    Frame("A new phone") { DocumentsScreen(p.documents, {}, {}, {}) }
                }
            }
        }
        waitFor { p.documents.docs != null }
        shot("docs-0-empty")
    }
}
