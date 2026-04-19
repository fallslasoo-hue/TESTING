"""
Server version optimized for cloud deployment (Render, Heroku, etc.)
"""

from flask import Flask, render_template, jsonify, send_from_directory
import threading
import time
from collections import deque
import logging
import os

# Disable Flask's default logging
log = logging.getLogger('werkzeug')
log.setLevel(logging.ERROR)

app = Flask(__name__, template_folder='server/templates')

# Stats tracking
stats = {
    "total_requests": 0,
    "requests_per_second": 0,
    "blocked_requests": 0,
    "start_time": time.time(),
    "recent_ips": {},
    "request_history": deque(maxlen=100)
}

# Rate limiting
ip_requests = {}
blocked_ips = set()
RATE_LIMIT = 10
RATE_WINDOW = 5
DEFENSE_ENABLED = False

stats_lock = threading.Lock()

@app.route('/')
def index():
    client_ip = request.headers.get('X-Forwarded-For', request.remote_addr)
    if ',' in client_ip:
        client_ip = client_ip.split(',')[0].strip()
    
    allowed, reason = update_stats(client_ip)
    
    if not allowed:
        return jsonify({
            "error": "Request blocked",
            "reason": reason,
            "defense": "active"
        }), 429
    
    return render_template('index.html', defense_enabled=DEFENSE_ENABLED)

@app.route('/api/stats')
def get_stats():
    with stats_lock:
        now = time.time()
        uptime = now - stats["start_time"]
        
        # Calculate RPS
        cutoff = now - 10
        recent = [t for t in stats["request_history"] if t > cutoff]
        rps = len(recent) / 10 if recent else 0
        
        # Clean old IPs
        active_ips = {ip: data for ip, data in stats["recent_ips"].items() 
                     if now - data["first_seen"] < 60}
        
        return jsonify({
            "total_requests": stats["total_requests"],
            "requests_per_second": round(rps, 2),
            "blocked_requests": stats["blocked_requests"],
            "uptime": round(uptime, 1),
            "unique_ips": len(active_ips),
            "defense_enabled": DEFENSE_ENABLED,
            "rate_limit": RATE_LIMIT,
            "rate_window": RATE_WINDOW,
            "top_ips": sorted(
                [(ip, data["count"], data["blocked"]) for ip, data in active_ips.items()],
                key=lambda x: x[1], 
                reverse=True
            )[:10]
        })

def update_stats(client_ip):
    with stats_lock:
        now = time.time()
        
        stats["total_requests"] += 1
        stats["request_history"].append(now)
        
        if client_ip not in stats["recent_ips"]:
            stats["recent_ips"][client_ip] = {"count": 0, "first_seen": now, "blocked": False}
        stats["recent_ips"][client_ip]["count"] += 1
        
        # Calculate RPS
        cutoff = now - 10
        recent = [t for t in stats["request_history"] if t > cutoff]
        stats["requests_per_second"] = len(recent) / 10 if recent else 0
        
        if DEFENSE_ENABLED:
            return check_rate_limit(client_ip)
        
        return True, None

def check_rate_limit(ip):
    now = time.time()
    
    if ip in blocked_ips:
        stats["blocked_requests"] += 1
        return False, "IP_BLOCKED"
    
    if ip not in ip_requests:
        ip_requests[ip] = deque()
    
    window_start = now - RATE_WINDOW
    while ip_requests[ip] and ip_requests[ip][0] < window_start:
        ip_requests[ip].popleft()
    
    ip_requests[ip].append(now)
    
    if len(ip_requests[ip]) > RATE_LIMIT:
        blocked_ips.add(ip)
        stats["recent_ips"][ip]["blocked"] = True
        stats["blocked_requests"] += 1
        return False, "RATE_LIMIT_EXCEEDED"
    
    return True, None

@app.route('/api/toggle-defense', methods=['POST'])
def toggle_defense():
    global DEFENSE_ENABLED
    DEFENSE_ENABLED = not DEFENSE_ENABLED
    return jsonify({"defense_enabled": DEFENSE_ENABLED})

@app.route('/api/reset', methods=['POST'])
def reset_stats():
    with stats_lock:
        stats["total_requests"] = 0
        stats["requests_per_second"] = 0
        stats["blocked_requests"] = 0
        stats["recent_ips"] = {}
        stats["request_history"].clear()
    global ip_requests, blocked_ips
    ip_requests = {}
    blocked_ips = set()
    return jsonify({"message": "Stats reset"})

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 761))
    app.run(host='0.0.0.0', port=port, threaded=True)
