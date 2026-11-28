package kz.kzsigner

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.aware.AttachCallback
import android.net.wifi.aware.DiscoverySessionCallback
import android.net.wifi.aware.PeerHandle
import android.net.wifi.aware.PublishConfig
import android.net.wifi.aware.PublishDiscoverySession
import android.net.wifi.aware.SubscribeConfig
import android.net.wifi.aware.SubscribeDiscoverySession
import android.net.wifi.aware.WifiAwareManager
import android.net.wifi.aware.WifiAwareNetworkInfo
import android.net.wifi.aware.WifiAwareNetworkSpecifier
import android.net.wifi.aware.WifiAwareSession
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.ParcelUuid
import java.net.Socket
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.suspendCancellableCoroutine
import kz.kzsigner.core.Aware
import kz.kzsigner.core.Connection
import kz.kzsigner.core.Invite
import kz.kzsigner.core.Radio
import kz.kzsigner.core.RadioLink

/** How the two phones are connected. */
enum class Way { WIFI, AWARE, BLUETOOTH }

/** A connection to the lawyer's phone, and what keeps its radio up until [release]. */
class Dialed(val connection: Connection, val way: Way, private val onRelease: () -> Unit = {}) {
    private val released = AtomicBoolean(false)

    fun release() {
        if (released.compareAndSet(false, true)) {
            connection.cut()
            onRelease()
        }
    }
}

/**
 * The ways in besides the network: Wi-Fi Aware and Bluetooth LE (docs/in-person-signing.md).
 * The lawyer's phone opens them for each QR code ([host]); a signer's phone connects with them
 * ([aware], [bluetooth]). [NoRadios] has neither (tests, phones without them).
 */
interface Radios {
    /** Wi-Fi Aware works on this phone now (hardware, permission, turned on). */
    val hasAware: Boolean

    /** Bluetooth LE works on this phone now. */
    val hasBluetooth: Boolean

    /** Opens [invite]'s ways in; a phone that connects over Bluetooth goes to [arrive]. */
    fun host(invite: Invite, arrive: (Connection) -> Unit)

    /** Closes what [host] opened. */
    fun unhost()

    /** Connects over Wi-Fi Aware. Throws when it can't. */
    suspend fun aware(aware: Aware): Dialed

    /** Connects over Bluetooth to the phone advertising [uuid]. Throws when it can't. */
    suspend fun bluetooth(uuid: String): Dialed
}

object NoRadios : Radios {
    override val hasAware = false
    override val hasBluetooth = false
    override fun host(invite: Invite, arrive: (Connection) -> Unit) {}
    override fun unhost() {}
    override suspend fun aware(aware: Aware): Dialed = throw IllegalStateException("no Wi-Fi Aware")
    override suspend fun bluetooth(uuid: String): Dialed = throw IllegalStateException("no Bluetooth")
}

/** The permissions the radios need on this Android version (asked when a meeting or a scan starts). */
fun radioPermissions(): Array<String> = when {
    Build.VERSION.SDK_INT >= 33 -> arrayOf(
        Manifest.permission.BLUETOOTH_SCAN,
        Manifest.permission.BLUETOOTH_CONNECT,
        Manifest.permission.BLUETOOTH_ADVERTISE,
        Manifest.permission.NEARBY_WIFI_DEVICES
    )

    Build.VERSION.SDK_INT >= 31 -> arrayOf(
        Manifest.permission.BLUETOOTH_SCAN,
        Manifest.permission.BLUETOOTH_CONNECT,
        Manifest.permission.BLUETOOTH_ADVERTISE,
        Manifest.permission.ACCESS_COARSE_LOCATION,
        Manifest.permission.ACCESS_FINE_LOCATION
    )

    else -> arrayOf(Manifest.permission.ACCESS_COARSE_LOCATION, Manifest.permission.ACCESS_FINE_LOCATION)
}

/** The app's Wi-Fi Aware service: one QR code's instance is its match filter. */
private const val AWARE_SERVICE = "kzsigner-sign"

// ISO/IEC 18013-5's characteristics, mdoc peripheral server mode
private val STATE: UUID = UUID.fromString("00000001-a123-48ce-896b-4c76973373e6")
private val CLIENT2SERVER: UUID = UUID.fromString("00000002-a123-48ce-896b-4c76973373e6")
private val SERVER2CLIENT: UUID = UUID.fromString("00000003-a123-48ce-896b-4c76973373e6")
private val CCCD: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
private const val START: Byte = 0x01
private const val END: Byte = 0x02

/** How long a packet may take to go out before the link counts as gone. */
private const val PACKET_MS = 5_000L

/** The largest MTU asked for (512 bytes of value, ATT's 3, and some). */
private const val MTU = 517

/** The radios of this phone. Needs [radioPermissions]; without them, it has none. */
@SuppressLint("MissingPermission")
class AndroidRadios(private val context: Context) : Radios {
    private val thread = HandlerThread("kzsigner-radios").apply { start() }
    private val handler = Handler(thread.looper)
    private val bt = context.getSystemService(BluetoothManager::class.java)
    private val awareManager: WifiAwareManager? =
        if (context.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI_AWARE)) {
            context.getSystemService(WifiAwareManager::class.java)
        } else {
            null
        }
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)

    private fun granted(vararg p: String) = p.all { context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

    override val hasAware
        get() = awareManager?.isAvailable == true &&
            if (Build.VERSION.SDK_INT >= 33) {
                granted(Manifest.permission.NEARBY_WIFI_DEVICES)
            } else {
                granted(Manifest.permission.ACCESS_FINE_LOCATION)
            }

    // Android 11 also needs location turned on to find the other phone
    override val hasBluetooth
        get() = (
            if (Build.VERSION.SDK_INT >= 31) {
                granted(
                    Manifest.permission.BLUETOOTH_SCAN,
                    Manifest.permission.BLUETOOTH_CONNECT,
                    Manifest.permission.BLUETOOTH_ADVERTISE
                )
            } else {
                granted(Manifest.permission.ACCESS_FINE_LOCATION)
            }
            ) &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE) &&
            bt?.adapter?.isEnabled == true

    // ---- the lawyer's phone ----

    private var hosting: Hosting? = null

    override fun host(invite: Invite, arrive: (Connection) -> Unit) {
        unhost()
        val h = Hosting()
        hosting = h
        invite.aware?.let { if (hasAware) h.aware(it, invite.port.toInt()) }
        invite.ble?.let { if (hasBluetooth) h.bluetooth(UUID.fromString(it), arrive) }
    }

    override fun unhost() {
        hosting?.close()
        hosting = null
    }

    /** One QR code's ways in. */
    private inner class Hosting {
        @Volatile private var awareSession: WifiAwareSession? = null

        @Volatile private var publish: PublishDiscoverySession? = null
        private val networks = mutableListOf<ConnectivityManager.NetworkCallback>()

        @Volatile private var server: BluetoothGattServer? = null

        @Volatile private var advertising: AdvertiseCallback? = null
        private val links = ConcurrentHashMap<String, RadioLink>()
        private val mtus = ConcurrentHashMap<String, Int>()
        private val sent = ConcurrentHashMap<String, LinkedBlockingQueue<Boolean>>()

        @Volatile private var closed = false

        /** Publishes the QR code's instance; each subscriber that says hello gets a data path to the port. */
        fun aware(a: Aware, port: Int) {
            val m = awareManager ?: return
            m.attach(
                object : AttachCallback() {
                    override fun onAttached(session: WifiAwareSession) {
                        if (closed) {
                            session.close()
                            return
                        }
                        awareSession = session
                        val config = PublishConfig.Builder()
                            .setServiceName(AWARE_SERVICE)
                            .setMatchFilter(listOf(a.id.toByteArray()))
                            .build()
                        session.publish(
                            config,
                            object : DiscoverySessionCallback() {
                                override fun onPublishStarted(session: PublishDiscoverySession) {
                                    publish = session
                                }

                                override fun onMessageReceived(peer: PeerHandle, message: ByteArray) {
                                    val p = publish ?: return
                                    if (closed) return
                                    val spec = WifiAwareNetworkSpecifier.Builder(p, peer)
                                        .setPskPassphrase(a.passphrase)
                                        .setPort(port)
                                        .build()
                                    val cb = object : ConnectivityManager.NetworkCallback() {}
                                    synchronized(networks) { networks += cb }
                                    connectivity.requestNetwork(awareRequest(spec), cb)
                                    p.sendMessage(peer, 0, "ok".toByteArray())
                                }
                            },
                            handler
                        )
                    }
                },
                handler
            )
        }

        /** The 18013-5 GATT service, advertised by the QR code's UUID. */
        fun bluetooth(uuid: UUID, arrive: (Connection) -> Unit) {
            val adapter = bt?.adapter ?: return
            val advertiser = adapter.bluetoothLeAdvertiser ?: return
            val service = BluetoothGattService(uuid, BluetoothGattService.SERVICE_TYPE_PRIMARY)
            val state = BluetoothGattCharacteristic(
                STATE,
                BluetoothGattCharacteristic.PROPERTY_NOTIFY or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
                BluetoothGattCharacteristic.PERMISSION_WRITE
            ).apply { addDescriptor(cccd()) }
            val c2s = BluetoothGattCharacteristic(
                CLIENT2SERVER,
                BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
                BluetoothGattCharacteristic.PERMISSION_WRITE
            )
            val s2c = BluetoothGattCharacteristic(
                SERVER2CLIENT,
                BluetoothGattCharacteristic.PROPERTY_NOTIFY,
                BluetoothGattCharacteristic.PERMISSION_WRITE
            ).apply { addDescriptor(cccd()) }
            service.addCharacteristic(state)
            service.addCharacteristic(c2s)
            service.addCharacteristic(s2c)

            /** Notifies [device] of one packet and waits until it went. */
            fun push(device: BluetoothDevice, packet: ByteArray): Boolean = synchronized(s2c) {
                // one notification in flight (and before Android 13, one value on the characteristic)
                val s = server ?: return false
                val q = sent.getOrPut(device.address) { LinkedBlockingQueue() }
                q.clear()
                val started = if (Build.VERSION.SDK_INT >= 33) {
                    s.notifyCharacteristicChanged(device, s2c, false, packet) == BluetoothStatusCodes.SUCCESS
                } else {
                    @Suppress("DEPRECATION")
                    s2c.value = packet
                    @Suppress("DEPRECATION")
                    s.notifyCharacteristicChanged(device, s2c, false)
                }
                started && q.poll(PACKET_MS, TimeUnit.MILLISECONDS) == true
            }

            val callback = object : BluetoothGattServerCallback() {
                override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
                    if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                        links.remove(device.address)?.closed()
                        mtus.remove(device.address)
                        sent.remove(device.address)?.offer(false)
                    }
                }

                override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
                    mtus[device.address] = mtu
                }

                override fun onNotificationSent(device: BluetoothDevice, status: Int) {
                    sent[device.address]?.offer(status == BluetoothGatt.GATT_SUCCESS)
                }

                override fun onDescriptorWriteRequest(
                    device: BluetoothDevice,
                    requestId: Int,
                    descriptor: BluetoothGattDescriptor,
                    preparedWrite: Boolean,
                    responseNeeded: Boolean,
                    offset: Int,
                    value: ByteArray?
                ) {
                    if (responseNeeded) server?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
                }

                override fun onCharacteristicWriteRequest(
                    device: BluetoothDevice,
                    requestId: Int,
                    characteristic: BluetoothGattCharacteristic,
                    preparedWrite: Boolean,
                    responseNeeded: Boolean,
                    offset: Int,
                    value: ByteArray?
                ) {
                    if (responseNeeded) server?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
                    val v = value ?: return
                    when (characteristic.uuid) {
                        STATE -> when (v.singleOrNull()) {
                            START -> {
                                if (closed) return
                                links.remove(device.address)?.closed()
                                val packet = (mtus[device.address] ?: 23) - 3
                                val link = RadioLink(
                                    object : Radio {
                                        override fun send(packet: ByteArray) = push(device, packet)
                                        override fun disconnect() {
                                            server?.cancelConnection(device)
                                        }
                                    },
                                    packet.toUInt()
                                )
                                links[device.address] = link
                                arrive(link.connection())
                            }

                            END -> links.remove(device.address)?.closed()
                        }

                        CLIENT2SERVER -> links[device.address]?.received(v)
                    }
                }

                override fun onServiceAdded(status: Int, service: BluetoothGattService) {
                    if (closed || status != BluetoothGatt.GATT_SUCCESS) return
                    val ad = object : AdvertiseCallback() {}
                    advertising = ad
                    advertiser.startAdvertising(
                        AdvertiseSettings.Builder()
                            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
                            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
                            .setConnectable(true)
                            .build(),
                        AdvertiseData.Builder().addServiceUuid(ParcelUuid(uuid)).build(),
                        ad
                    )
                }
            }
            val s = bt.openGattServer(context, callback) ?: return
            server = s
            s.addService(service)
        }

        fun close() {
            closed = true
            publish?.close()
            awareSession?.close()
            synchronized(networks) {
                networks.forEach { runCatching { connectivity.unregisterNetworkCallback(it) } }
                networks.clear()
            }
            advertising?.let { runCatching { bt?.adapter?.bluetoothLeAdvertiser?.stopAdvertising(it) } }
            links.values.forEach { it.closed() }
            links.clear()
            sent.values.forEach { it.offer(false) }
            server?.close()
        }
    }

    // ---- a signer's phone ----

    override suspend fun aware(aware: Aware): Dialed = suspendCancellableCoroutine { cont ->
        val m = awareManager ?: return@suspendCancellableCoroutine cont.fail("no Wi-Fi Aware")
        // set on the radios' thread, read by release from any
        val session = AtomicReference<WifiAwareSession?>()
        val subscribe = AtomicReference<SubscribeDiscoverySession?>()
        val network = AtomicReference<ConnectivityManager.NetworkCallback?>()
        val done = AtomicBoolean(false)
        val said = AtomicBoolean(false)
        val connecting = AtomicBoolean(false)
        val release = {
            network.get()?.let { runCatching { connectivity.unregisterNetworkCallback(it) } }
            subscribe.get()?.close()
            session.get()?.close()
        }
        cont.invokeOnCancellation { if (done.compareAndSet(false, true)) release() }
        fun fail(why: String) {
            if (done.compareAndSet(false, true)) {
                release()
                cont.resumeWithException(IllegalStateException(why))
            }
        }

        /** The link is up: connects to the lawyer's phone over it (off the radios' thread: it blocks). */
        fun connect(n: Network, addr: java.net.Inet6Address, port: Int) = Thread {
            try {
                val socket: Socket = n.socketFactory.createSocket(addr, port)
                val fd = ParcelFileDescriptor.fromSocket(socket).detachFd()
                val c = Connection.fromFd(fd)
                if (done.compareAndSet(false, true)) {
                    cont.resume(
                        Dialed(c, Way.AWARE) {
                            runCatching { socket.close() }
                            release()
                        }
                    )
                } else {
                    c.cut()
                    socket.close()
                }
            } catch (e: Exception) {
                fail("Wi-Fi Aware connect: $e")
            }
        }.start()

        m.attach(
            object : AttachCallback() {
                override fun onAttachFailed() = fail("Wi-Fi Aware attach failed")

                override fun onAttached(s: WifiAwareSession) {
                    session.set(s)
                    if (done.get()) {
                        s.close()
                        return
                    }
                    val config = SubscribeConfig.Builder()
                        .setServiceName(AWARE_SERVICE)
                        .setMatchFilter(listOf(aware.id.toByteArray()))
                        .build()
                    s.subscribe(
                        config,
                        object : DiscoverySessionCallback() {
                            override fun onSubscribeStarted(sub: SubscribeDiscoverySession) {
                                subscribe.set(sub)
                            }

                            override fun onSessionConfigFailed() = fail("Wi-Fi Aware subscribe failed")

                            override fun onMessageSendFailed(messageId: Int) = fail("Wi-Fi Aware hello not sent")

                            override fun onServiceDiscovered(peer: PeerHandle, info: ByteArray, filter: List<ByteArray>) {
                                if (said.getAndSet(true)) return
                                subscribe.get()?.sendMessage(peer, 1, "hello".toByteArray())
                            }

                            // the lawyer's phone asked for its end of the link first: now this end
                            override fun onMessageReceived(peer: PeerHandle, message: ByteArray) {
                                val sub = subscribe.get() ?: return
                                if (network.get() != null || done.get()) return
                                val spec = WifiAwareNetworkSpecifier.Builder(sub, peer)
                                    .setPskPassphrase(aware.passphrase)
                                    .build()
                                val cb = object : ConnectivityManager.NetworkCallback() {
                                    override fun onCapabilitiesChanged(n: Network, caps: NetworkCapabilities) {
                                        val i = caps.transportInfo as? WifiAwareNetworkInfo ?: return
                                        val addr = i.peerIpv6Addr ?: return
                                        if (done.get() || connecting.getAndSet(true)) return
                                        connect(n, addr, i.port)
                                    }

                                    override fun onUnavailable() = fail("Wi-Fi Aware link refused")
                                }
                                network.set(cb)
                                connectivity.requestNetwork(awareRequest(spec), cb)
                            }
                        },
                        handler
                    )
                }
            },
            handler
        )
    }

    override suspend fun bluetooth(uuid: String): Dialed = suspendCancellableCoroutine { cont ->
        val adapter = bt?.adapter ?: return@suspendCancellableCoroutine cont.fail("no Bluetooth")
        val scanner = adapter.bluetoothLeScanner ?: return@suspendCancellableCoroutine cont.fail("no Bluetooth")
        val service = UUID.fromString(uuid)
        val done = AtomicBoolean(false)
        val closed = AtomicBoolean(false)
        val gatt = AtomicReference<BluetoothGatt?>()
        val link = AtomicReference<RadioLink?>()
        val mtu = AtomicInteger(23)
        // the radio's answer to the one write in flight
        val written = LinkedBlockingQueue<Boolean>()
        val writing = Any()
        val scanning = AtomicBoolean(true)
        lateinit var scan: ScanCallback

        /** Ends it all, once; doesn't wait (the end is only said if the radio takes it at once). */
        fun shut(state: BluetoothGattCharacteristic?) {
            if (scanning.getAndSet(false)) runCatching { scanner.stopScan(scan) }
            if (closed.getAndSet(true)) return
            link.get()?.closed()
            written.offer(false)
            val g = gatt.get() ?: return
            handler.post {
                if (state != null) {
                    runCatching {
                        if (Build.VERSION.SDK_INT >= 33) {
                            g.writeCharacteristic(state, byteArrayOf(END), BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE)
                        } else {
                            @Suppress("DEPRECATION")
                            state.value = byteArrayOf(END)
                            @Suppress("DEPRECATION")
                            g.writeCharacteristic(state)
                        }
                    }
                }
                runCatching { g.disconnect() }
                runCatching { g.close() }
            }
        }
        cont.invokeOnCancellation { if (done.compareAndSet(false, true)) shut(null) }
        fun fail(why: String) {
            if (done.compareAndSet(false, true)) {
                shut(null)
                cont.resumeWithException(IllegalStateException(why))
            }
        }

        /** Writes one packet (or the state) without response and waits for the radio to take it. */
        fun write(g: BluetoothGatt, c: BluetoothGattCharacteristic, value: ByteArray): Boolean = synchronized(writing) {
            repeat(50) {
                if (closed.get()) return false
                written.clear()
                val started = if (Build.VERSION.SDK_INT >= 33) {
                    g.writeCharacteristic(c, value, BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE) ==
                        BluetoothStatusCodes.SUCCESS
                } else {
                    @Suppress("DEPRECATION")
                    c.writeType = BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
                    @Suppress("DEPRECATION")
                    c.value = value
                    @Suppress("DEPRECATION")
                    g.writeCharacteristic(c)
                }
                if (started) return written.poll(PACKET_MS, TimeUnit.MILLISECONDS) == true
                Thread.sleep(20) // busy with the last one
            }
            false
        }

        val callback = object : BluetoothGattCallback() {
            override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
                when (newState) {
                    BluetoothProfile.STATE_CONNECTED -> if (!g.requestMtu(MTU)) g.discoverServices()

                    BluetoothProfile.STATE_DISCONNECTED -> {
                        fail("Bluetooth disconnected")
                        shut(null)
                    }
                }
            }

            override fun onMtuChanged(g: BluetoothGatt, value: Int, status: Int) {
                if (status == BluetoothGatt.GATT_SUCCESS) mtu.set(value)
                g.discoverServices()
            }

            override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
                val s2c = g.getService(service)?.getCharacteristic(SERVER2CLIENT)
                    ?: return fail("not the lawyer's phone")
                g.setCharacteristicNotification(s2c, true)
                val d = s2c.getDescriptor(CCCD) ?: return fail("not the lawyer's phone")
                val on = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                if (Build.VERSION.SDK_INT >= 33) {
                    g.writeDescriptor(d, on)
                } else {
                    @Suppress("DEPRECATION")
                    d.value = on
                    @Suppress("DEPRECATION")
                    g.writeDescriptor(d)
                }
            }

            override fun onDescriptorWrite(g: BluetoothGatt, d: BluetoothGattDescriptor, status: Int) {
                if (status != BluetoothGatt.GATT_SUCCESS) return fail("Bluetooth notifications refused")
                val svc = g.getService(service) ?: return fail("not the lawyer's phone")
                val state = svc.getCharacteristic(STATE) ?: return fail("not the lawyer's phone")
                val c2s = svc.getCharacteristic(CLIENT2SERVER) ?: return fail("not the lawyer's phone")
                // off the radio's thread: a write waits for its callback on it
                Thread {
                    if (!write(g, state, byteArrayOf(START))) return@Thread fail("Bluetooth start refused")
                    val l = RadioLink(
                        object : Radio {
                            override fun send(packet: ByteArray) = write(g, c2s, packet)
                            override fun disconnect() = shut(state)
                        },
                        (mtu.get() - 3).toUInt()
                    )
                    link.set(l)
                    if (done.compareAndSet(false, true)) {
                        cont.resume(Dialed(l.connection(), Way.BLUETOOTH) { shut(state) })
                    } else {
                        l.closed()
                    }
                }.start()
            }

            override fun onCharacteristicWrite(g: BluetoothGatt, c: BluetoothGattCharacteristic, status: Int) {
                written.offer(status == BluetoothGatt.GATT_SUCCESS)
            }

            override fun onCharacteristicChanged(g: BluetoothGatt, c: BluetoothGattCharacteristic, value: ByteArray) {
                if (c.uuid == SERVER2CLIENT) link.get()?.received(value)
            }

            @Deprecated("before Android 13")
            override fun onCharacteristicChanged(g: BluetoothGatt, c: BluetoothGattCharacteristic) {
                @Suppress("DEPRECATION")
                if (Build.VERSION.SDK_INT < 33 && c.uuid == SERVER2CLIENT) link.get()?.received(c.value)
            }
        }
        scan = object : ScanCallback() {
            override fun onScanResult(type: Int, result: ScanResult) {
                if (!scanning.getAndSet(false)) return
                runCatching { scanner.stopScan(this) }
                if (done.get()) return
                gatt.set(result.device.connectGatt(context, false, callback, BluetoothDevice.TRANSPORT_LE, 0, handler))
            }

            override fun onScanFailed(errorCode: Int) = fail("Bluetooth scan failed: $errorCode")
        }
        scanner.startScan(
            listOf(ScanFilter.Builder().setServiceUuid(ParcelUuid(service)).build()),
            ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(),
            scan
        )
    }

    private fun awareRequest(spec: WifiAwareNetworkSpecifier) = NetworkRequest.Builder()
        .addTransportType(NetworkCapabilities.TRANSPORT_WIFI_AWARE)
        .setNetworkSpecifier(spec)
        .build()

    private fun cccd() = BluetoothGattDescriptor(
        CCCD,
        BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE
    )
}

private fun CancellableContinuation<Dialed>.fail(why: String) = resumeWithException(IllegalStateException(why))
