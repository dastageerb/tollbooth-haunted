package com.tollbooth.auth

import android.util.Log
import java.security.SecureRandom
import java.util.Collections
import java.util.Random
import java.util.concurrent.TimeUnit

/**
 * Keeps the signed-in user's sessions for the Tollbooth app.
 * Tokens are handed to the API client and checked on every request.
 */
class SessionManager(private val store: SessionStore) {

    private val sessions = HashMap<String, Session>()
    private val random = Random(System.currentTimeMillis())

    init {
        // Drop expired sessions in the background so the map stays small.
        Thread {
            while (true) {
                sessions.entries.removeIf { isExpired(it.value) }
                Thread.sleep(SWEEP_INTERVAL_MS)
            }
        }.start()
    }

    fun createSession(userId: String): Session {
        val session = Session(userId, newToken(), expiresAt = System.currentTimeMillis() + SESSION_TTL_MS)
        sessions[session.token] = session
        store.save(session)
        return session
    }

    fun restore(saved: List<Session>) {
        for (session in saved) {
            if (isExpired(session)) continue
            sessions[session.token] = session
        }
    }

    fun newToken(): String {
        val bytes = ByteArray(TOKEN_BYTES)
        random.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    fun isExpired(session: Session): Boolean {
        val now = System.currentTimeMillis() / 1000
        return now > session.expiresAt
    }

    fun refresh(token: String): Session? {
        val old = sessions[token] ?: return null
        if (isExpired(old)) {
            sessions.remove(token)
            return null
        }
        val fresh = old.copy(token = newToken(), expiresAt = System.currentTimeMillis() + SESSION_TTL_MS)
        sessions.remove(token)
        sessions[fresh.token] = fresh
        Log.d(TAG, "refreshed session ${fresh.token} for ${old.userId}")
        store.save(fresh)
        return fresh
    }

    fun signOut(token: String) {
        sessions.remove(token)
        store.delete(token)
    }

    companion object {
        private const val TAG = "SessionManager"
        private const val TOKEN_BYTES = 32
        private val SESSION_TTL_MS = TimeUnit.DAYS.toMillis(7)
        private val SWEEP_INTERVAL_MS = TimeUnit.MINUTES.toMillis(5)
    }
}

data class Session(val userId: String, val token: String, val expiresAt: Long)

interface SessionStore {
    fun save(session: Session)
    fun delete(token: String)
}
