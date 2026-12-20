package local.lazywolf.client.vpn

/** One entry of the platform's exit history for this package, reduced to what the decision needs. */
class ProcessExit(
    val processName: String?,
    val pid: Int,
    val timestampMillis: Long,
    val userRequested: Boolean
)

/**
 * The exit history of this package (ActivityManager.getHistoricalProcessExitReasons
 * on the device, a fake in the offline checks). It may throw; any failure
 * means the previous exit is unknown.
 */
fun interface ProcessExitHistory {
    fun recentExits(): List<ProcessExit>
}

/**
 * Decides whether the previous main process was force-stopped (bug 6), the
 * only exit after which an ACTIVE journal record cannot be restored by the
 * platform: force-stop cancels the START_STICKY restart. After a low-memory
 * kill, crash, ANR or signal the sticky restart is still pending, and when the
 * user opens the app Android starts the Activity before it runs that restart
 * (ActiveServices.attachApplicationLocked), so ending the session there would
 * break a connection the system is about to restore.
 *
 * Only API 30+ has the exit history; below that the answer is always "no".
 * The record used is the newest one of the main process, by timestamp, that
 * is not this process (other pid) and ended no later than this process
 * started. It must also be no older than the last journal write, which
 * produced the ACTIVE record: an older record belongs to a process that ended
 * before this session existed (for example the exit of the process that ran
 * before the one holding the session, when that one's exit was not recorded,
 * or a record from before a reboot). Only REASON_USER_REQUESTED counts; every
 * other reason, an empty history, an unknown journal time or any failure
 * means "no", which leaves the journal to the sticky restart.
 */
object PreviousProcessExit {
    const val MIN_SDK = 30
    /** Enough to find the main process past a few exits of the native worker process. */
    const val MAX_RECORDS = 16
    /** Process start is derived from two clocks; allow for their rounding. */
    const val START_SLACK_MILLIS = 2_000L

    fun endedByUser(
        sdkInt: Int,
        history: ProcessExitHistory?,
        mainProcess: String,
        currentPid: Int,
        processStartMillis: Long,
        journalWrittenMillis: Long?
    ): Boolean {
        if (sdkInt < MIN_SDK || history == null) return false
        val written = journalWrittenMillis?.takeIf { it > 0 } ?: return false
        val exits = try { history.recentExits() } catch (_: Exception) { return false } catch (_: LinkageError) { return false }
        val previous = exits
            .filter { it.processName == mainProcess && it.pid != currentPid &&
                it.timestampMillis <= processStartMillis + START_SLACK_MILLIS }
            .maxByOrNull { it.timestampMillis } ?: return false
        return previous.timestampMillis >= written && previous.userRequested
    }
}