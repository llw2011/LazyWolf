package local.lazywolf.client

import android.content.Context
import android.graphics.Typeface
import android.text.format.DateFormat
import android.widget.LinearLayout
import android.widget.TextView
import local.lazywolf.client.vpn.VpnDetails

/** Only explicit public fields enter this view; it never receives raw profile JSON. */
internal class ConnectionDetailsView(
    context: Context,
    deviceName: String,
    private val savedEndpoint: String,
    address: String
) : LinearLayout(context) {
    /** Standard View constructor for tooling; the app supplies public fields explicitly. */
    constructor(context: Context) : this(context, "", "", "")

    private val endpoint: TextView
    private val handshake: TextView
    private val traffic: TextView

    init {
        id = R.id.connection_details
        orientation = VERTICAL
        setPadding(dp(24), dp(8), dp(24), dp(8))
        row(R.string.detail_device, deviceName, R.id.details_device)
        endpoint = row(R.string.detail_server, savedEndpoint, R.id.details_endpoint)
        row(R.string.detail_address, address, R.id.details_address)
        handshake = row(R.string.detail_handshake, context.getString(R.string.handshake_never), R.id.details_handshake)
        traffic = row(R.string.detail_traffic, "", R.id.details_traffic)
        update(null)
    }

    fun update(details: VpnDetails?) {
        endpoint.text = details?.endpoint ?: savedEndpoint
        val locale = resources.configuration.locales[0]
        val use24Hour = DateFormat.is24HourFormat(context)
        val timePattern = DateFormat.getBestDateTimePattern(locale, if (use24Hour) "Hms" else "hms")
        handshake.text = ConnectionFormat.handshake(details?.lastHandshakeEpochMillis, locale = locale,
            timePattern = timePattern, use24Hour = use24Hour) ?: context.getString(R.string.handshake_never)
        traffic.text = context.getString(R.string.traffic_summary,
            ConnectionFormat.bytes(details?.rxBytes ?: 0, resources.configuration.locales[0]),
            ConnectionFormat.bytes(details?.txBytes ?: 0, resources.configuration.locales[0]))
    }

    private fun row(title: Int, value: String, viewId: Int): TextView {
        addView(TextView(context).apply {
            text = context.getString(title)
            textSize = 13f
            setTextColor(context.getColor(R.color.muted))
        }, LayoutParams(-1, -2).apply { topMargin = dp(16) })
        return TextView(context).apply {
            id = viewId
            text = value
            textSize = 16f
            typeface = Typeface.create("sans-serif", Typeface.NORMAL)
            setTextColor(context.getColor(R.color.ink))
            setLineSpacing(dp(3).toFloat(), 1f)
        }.also { addView(it, LayoutParams(-1, -2).apply { topMargin = dp(4) }) }
    }

    private fun dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()
}
