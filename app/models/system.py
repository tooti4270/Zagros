from pydantic import BaseModel


class SystemStats(BaseModel):
    version: str
    mem_total: int
    mem_used: int
    cpu_cores: int
    cpu_usage: float
    total_user: int
    online_users: int
    users_active: int
    users_on_hold: int
    users_disabled: int
    users_expired: int
    users_limited: int
    incoming_bandwidth: int
    outgoing_bandwidth: int
    incoming_bandwidth_speed: int
    outgoing_bandwidth_speed: int
    # Rebecca-parity item 5: disk gauge + the all-core traffic total the
    # dashboard cards show (incoming + outgoing, spelled out for API
    # consumers that should not have to know the legacy field meanings).
    disk_total: int = 0
    disk_used: int = 0
    total_traffic: int = 0
