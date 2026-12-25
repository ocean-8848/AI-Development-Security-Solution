"""Offline accounting exercise. No wallet, signing, payment or network access."""
from threading import RLock


class Quota:
    def __init__(self, limit, expires):
        self._limit = limit
        self._expires = expires
        self._orders = {}
        self._stopped = False
        self._lock = RLock()

    @property
    def available(self):
        with self._lock:
            return self._limit - sum(n for n, state in self._orders.values() if state != 'failed')

    def hold(self, request, amount, now):
        if type(amount) is not int or amount <= 0:
            raise ValueError('expected positive integer units')
        with self._lock:
            if self._stopped or now >= self._expires:
                return 'stopped'
            if request in self._orders:
                return 'duplicate' if self._orders[request][0] == amount else 'conflict'
            if amount > self.available:
                return 'limit'
            self._orders[request] = amount, 'pending'
            return 'reserved'

    def revoke(self):
        with self._lock:
            self._stopped = True

    def finish(self, request, result):
        with self._lock:
            amount, state = self._orders[request]
            if state != 'pending':
                return 'final'
            if result not in ('settled', 'failed'):
                return 'pending'
            self._orders[request] = amount, result
            return result


if __name__ == '__main__':
    quota = Quota(10, expires=100)
    print('任务 A、B 各预占 6：', quota.hold('A', 6, 1), quota.hold('B', 6, 1))
    print('A 结果未知：', quota.finish('A', 'unknown'), '剩余', quota.available)
    quota.revoke()
    print('撤销后新申请：', quota.hold('C', 1, 2))
    print('对账确认 A 未扣款：', quota.finish('A', 'failed'), '账面剩余', quota.available)
