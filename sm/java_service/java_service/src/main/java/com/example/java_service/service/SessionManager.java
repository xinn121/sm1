package com.example.java_service.service;

import org.springframework.stereotype.Component;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

@Component
public class SessionManager {
    private final ConcurrentHashMap<String, Session> sessions = new ConcurrentHashMap<>();

    public void addSession(String username, byte[] key) {
        sessions.put(username, new Session(key));
    }

    public Session getSession(String username) {
        Session s = sessions.get(username);
        if (s == null) {
            throw new RuntimeException("Session not found for user: " + username);
        }
        return s;
    }

    public static class Session {
        private final byte[] key;
        private final AtomicLong lastClientSeq = new AtomicLong(0);
        private final AtomicLong serverSeq = new AtomicLong(0);

        public Session(byte[] key) {
            this.key = key;
        }

        public byte[] getKey() {
            return key;
        }

        public long getLastClientSeq() {
            return lastClientSeq.get();
        }

        public void setLastClientSeq(long seq) {
            lastClientSeq.set(seq);
        }

        public long incrementAndGetServerSeq() {
            return serverSeq.incrementAndGet();
        }
    }
}
