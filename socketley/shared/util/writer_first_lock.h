#pragma once
// A reader-writer lock whose writer goes before the readers that come after it, so a loop that writes now and then
// between many readers on helper threads is never starved by them, as it can be by std::shared_mutex on glibc.
#include <pthread.h>

namespace socketley
{

class writer_first_lock
{
public:
    writer_first_lock()
    {
        pthread_rwlockattr_t a;
        pthread_rwlockattr_init(&a);
        pthread_rwlockattr_setkind_np(&a, PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP);
        pthread_rwlock_init(&m_l, &a);
        pthread_rwlockattr_destroy(&a);
    }
    ~writer_first_lock() { pthread_rwlock_destroy(&m_l); }
    writer_first_lock(const writer_first_lock&) = delete;
    writer_first_lock& operator=(const writer_first_lock&) = delete;

    void lock() { pthread_rwlock_wrlock(&m_l); }
    void unlock() { pthread_rwlock_unlock(&m_l); }
    void lock_shared() { pthread_rwlock_rdlock(&m_l); }
    void unlock_shared() { pthread_rwlock_unlock(&m_l); }

private:
    pthread_rwlock_t m_l;
};

}   // namespace socketley
