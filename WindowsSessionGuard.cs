using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;

namespace BrowserGuardFirewall
{
    public interface IWindowsSessionGuard
    {
        long Epoch { get; }
        bool IsUnlockedActiveSession(int sessionId);
        void InvalidateAll();
    }

    // Values match WTS_SESSION_* notifications without making GUI/setup assemblies
    // depend on System.ServiceProcess merely to share the engine.
    public enum SessionNotification
    {
        ConsoleConnect = 1, ConsoleDisconnect = 2, RemoteConnect = 3,
        RemoteDisconnect = 4, SessionLogon = 5, SessionLogoff = 6,
        SessionLock = 7, SessionUnlock = 8, SessionRemoteControl = 9
    }

    public sealed class WindowsSessionGuard : IWindowsSessionGuard
    {
        private readonly object stateSync = new object();
        private readonly Dictionary<int, bool> lockedSessions = new Dictionary<int, bool>();
        private readonly Func<int, bool> liveQuery;
        private long epoch;
        private bool suspended;

        public WindowsSessionGuard() : this(QueryUnlockedActiveSession)
        {
            InitializeSessionSnapshot();
        }

        // Injectable query is used by tests; it never touches the real desktop.
        public WindowsSessionGuard(Func<int, bool> queryUnlockedActive)
        {
            if (queryUnlockedActive == null) throw new ArgumentNullException("queryUnlockedActive");
            liveQuery = queryUnlockedActive;
        }

        public WindowsSessionGuard(Func<int, bool> queryUnlockedActive, int[] initialSessionIds)
            : this(queryUnlockedActive)
        {
            if (initialSessionIds != null) foreach (int sessionId in initialSessionIds) ObserveInitialSession(sessionId);
        }

        public long Epoch { get { return Interlocked.Read(ref epoch); } }

        public void InvalidateAll() { Interlocked.Increment(ref epoch); }

        public void SetRequestsSuspended(bool value)
        {
            // This monitor is independent of the engine and is never held across
            // WTS/PBKDF2/firewall calls. Publish the veto and epoch atomically.
            lock (stateSync) { suspended = value; Interlocked.Increment(ref epoch); }
        }

        public void NotifySessionChange(SessionNotification reason, int sessionId)
        {
            bool canBecomeUnlocked = reason == SessionNotification.SessionUnlock || reason == SessionNotification.SessionLogon || reason == SessionNotification.ConsoleConnect || reason == SessionNotification.RemoteConnect;
            lock (stateSync)
            {
                Interlocked.Increment(ref epoch);
                if (sessionId <= 0) return;
                // Removing a cached veto never grants access: every fresh PIN
                // request still has to pass the real WTS Active+Unlocked query.
                // A notification can arrive before WTS updates its flags; keeping
                // an unlock notification cached as "locked" would veto forever.
                lockedSessions[sessionId] = !canBecomeUnlocked;
            }
            // Read the transition's live status as well, but never let a slow
            // query overwrite a more recent lock notification. A transient false
            // query is not cached forever; a later PIN request checks WTS anew.
            if (canBecomeUnlocked) { try { liveQuery(sessionId); } catch { } }
        }

        public bool IsUnlockedActiveSession(int sessionId)
        {
            if (sessionId <= 0) return false;
            long generation = Epoch;
            lock (stateSync)
            {
                bool knownLocked;
                if (suspended || (lockedSessions.TryGetValue(sessionId, out knownLocked) && knownLocked)) return false;
            }
            bool unlocked;
            try { unlocked = liveQuery(sessionId); } catch { return false; }
            lock (stateSync)
            {
                bool knownLocked;
                return unlocked && !suspended && Epoch == generation && (!lockedSessions.TryGetValue(sessionId, out knownLocked) || !knownLocked);
            }
        }

        private void InitializeSessionSnapshot()
        {
            IntPtr buffer = IntPtr.Zero;
            try
            {
                int count;
                if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out buffer, out count) || count < 0 || count > 10000) return;
                int size = Marshal.SizeOf(typeof(WtsSessionInfo));
                for (int index = 0; index < count; index++)
                {
                    WtsSessionInfo session = (WtsSessionInfo)Marshal.PtrToStructure(IntPtr.Add(buffer, index * size), typeof(WtsSessionInfo));
                    if (session.SessionId <= 0) continue;
                    ObserveInitialSession(session.SessionId);
                }
            }
            catch { /* Unknown state remains vetoed by the live query. */ }
            finally { if (buffer != IntPtr.Zero) WTSFreeMemory(buffer); }
        }

        private void ObserveInitialSession(int sessionId)
        {
            if (sessionId <= 0) return;
            bool unlocked = false;
            try { unlocked = liveQuery(sessionId); } catch { }
            // A startup WTS failure/unknown/disconnected observation must not
            // become a permanent veto. Every request re-queries current state;
            // only actual lock/disconnect notifications set sticky vetoes.
            if (unlocked) lock (stateSync) { if (!lockedSessions.ContainsKey(sessionId)) lockedSessions[sessionId] = false; }
        }

        public static bool QueryUnlockedActiveSession(int sessionId)
        {
            if (sessionId <= 0) return false;
            IntPtr buffer = IntPtr.Zero;
            try
            {
                int size;
                // WTSSessionInfoEx = 25. WTSINFOEX's LEVEL1 union is 8-byte
                // aligned on x86/x64; the first fields are session/state/flags.
                if (!WTSQuerySessionInformation(IntPtr.Zero, sessionId, 25, out buffer, out size) || buffer == IntPtr.Zero || size < 20) return false;
                return Marshal.ReadInt32(buffer, 0) == 1 && Marshal.ReadInt32(buffer, 8) == sessionId && Marshal.ReadInt32(buffer, 12) == 0 && Marshal.ReadInt32(buffer, 16) == 1;
                // WTSActive=0, WTS_SESSIONSTATE_UNLOCK=1 on Windows 10/11.
            }
            catch { return false; }
            finally { if (buffer != IntPtr.Zero) WTSFreeMemory(buffer); }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WtsSessionInfo
        {
            public int SessionId;
            public IntPtr StationName;
            public int State;
        }
        [DllImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW", SetLastError = true)]
        private static extern bool WTSQuerySessionInformation(IntPtr server, int sessionId, int infoClass, out IntPtr buffer, out int bytesReturned);
        [DllImport("wtsapi32.dll", EntryPoint = "WTSEnumerateSessionsW", SetLastError = true)]
        private static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr sessions, out int count);
        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr memory);
    }
}
