"""Orbit Security Social State & Deduplication Engine (social_state.py).

Provides robust SQLite (WAL mode) persistence, in-memory O(1) deduplication,
midnight UTC rollover tracking, and atomic JSON telemetry mirroring.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import datetime
from enum import Enum
import json
import logging
import os
from pathlib import Path
import random
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from orbit_security.notifications import WebhookDispatcher

logger = logging.getLogger(__name__)


class SocialStateManager:
    """Manages persistent action deduplication, daily rollover counters, and audit telemetry."""

    def __init__(
        self,
        db_path: Optional[str | Path] = None,
        json_export_path: Optional[str | Path] = None,
    ):
        base_dir = Path(__file__).resolve().parent.parent.parent
        data_dir = base_dir / "data"
        data_dir.mkdir(parents=True, exist_ok=True)

        self.db_path = Path(db_path) if db_path else data_dir / "orbit_social.db"
        self.json_export_path = Path(json_export_path) if json_export_path else data_dir / "social_history.json"
        self.lock = threading.Lock()

        # In-memory deduplication cache: set of (tweet_id, action_type)
        self._dedup_cache: Set[Tuple[str, str]] = set()

        self._init_db()
        self._load_dedup_cache()

    @contextmanager
    def _get_connection(self):
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self):
        """Initializes database schema with WAL mode and compound indexes."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS social_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tweet_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    author_handle TEXT,
                    target_domain TEXT,
                    audit_score INTEGER,
                    content_snippet TEXT,
                    status TEXT NOT NULL CHECK(status IN ('SUCCESS', 'FAILED', 'SIMULATED')),
                    error_message TEXT,
                    created_at_utc TEXT NOT NULL,
                    metadata_json TEXT
                );
                """
            )
            cursor.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_actions_dedup 
                ON social_actions (tweet_id, action_type);
                """
            )
            cursor.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_actions_date 
                ON social_actions (created_at_utc);
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS daily_quota_history (
                    date_utc TEXT PRIMARY KEY,
                    posts_count INTEGER DEFAULT 0,
                    replies_count INTEGER DEFAULT 0,
                    likes_count INTEGER DEFAULT 0,
                    reposts_count INTEGER DEFAULT 0,
                    follows_count INTEGER DEFAULT 0,
                    errors_count INTEGER DEFAULT 0,
                    circuit_trips_count INTEGER DEFAULT 0,
                    updated_at_utc TEXT NOT NULL
                );
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS circuit_incidents (
                    incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    breaker_type TEXT NOT NULL,
                    status_entered TEXT NOT NULL,
                    trigger_detail TEXT NOT NULL,
                    cooldown_seconds INTEGER NOT NULL,
                    tripped_at_utc TEXT NOT NULL,
                    resolved_at_utc TEXT
                );
                """
            )
            conn.commit()

    def _load_dedup_cache(self):
        """Hydrates the in-memory deduplication set from SQLite."""
        with self.lock:
            self._dedup_cache.clear()
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT tweet_id, action_type FROM social_actions WHERE status = 'SUCCESS'"
                )
                for row in cursor.fetchall():
                    self._dedup_cache.add((str(row["tweet_id"]), str(row["action_type"])))

    def is_interacted(self, tweet_id: str, action_type: str) -> bool:
        """O(1) in-memory check if tweet has already received this action."""
        key = (str(tweet_id), str(action_type).upper())
        with self.lock:
            if key in self._dedup_cache:
                return True

        # Fallback query
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT 1 FROM social_actions WHERE tweet_id = ? AND action_type = ? AND status = 'SUCCESS' LIMIT 1",
                (str(tweet_id), str(action_type).upper()),
            )
            found = cursor.fetchone() is not None
            if found:
                with self.lock:
                    self._dedup_cache.add(key)
            return found

    def record_action(
        self,
        tweet_id: str,
        action_type: str,
        author_handle: Optional[str] = None,
        target_domain: Optional[str] = None,
        audit_score: Optional[int] = None,
        content_snippet: Optional[str] = None,
        status: str = "SUCCESS",
        error_message: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Records an action atomically in SQLite and updates the in-memory cache."""
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        date_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        act_upper = str(action_type).upper()

        meta_str = json.dumps(metadata or {}, ensure_ascii=False)

        with self.lock:
            try:
                with self._get_connection() as conn:
                    cursor = conn.cursor()
                    # Check existing status to guard against quota history inflation on retry/probes
                    cursor.execute(
                        "SELECT status FROM social_actions WHERE tweet_id = ? AND action_type = ?",
                        (str(tweet_id), act_upper),
                    )
                    existing_row = cursor.fetchone()
                    prev_status = existing_row["status"] if existing_row else None

                    cursor.execute(
                        """
                        INSERT INTO social_actions 
                        (tweet_id, action_type, author_handle, target_domain, audit_score, content_snippet, status, error_message, created_at_utc, metadata_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(tweet_id, action_type) DO UPDATE SET
                            author_handle = excluded.author_handle,
                            target_domain = excluded.target_domain,
                            audit_score = excluded.audit_score,
                            content_snippet = excluded.content_snippet,
                            status = excluded.status,
                            error_message = excluded.error_message,
                            metadata_json = excluded.metadata_json
                        """,
                        (
                            str(tweet_id),
                            act_upper,
                            author_handle,
                            target_domain,
                            audit_score,
                            content_snippet,
                            status,
                            error_message,
                            now_utc,
                            meta_str,
                        ),
                    )

                    # Update daily counts if status newly transitioned to SUCCESS or FAILED
                    if status == "SUCCESS" and prev_status != "SUCCESS":
                        col_map = {
                            "ORIGINAL_POST": "posts_count",
                            "POST": "posts_count",
                            "REPLY": "replies_count",
                            "LIKE": "likes_count",
                            "REPOST": "reposts_count",
                            "RETWEET": "reposts_count",
                            "FOLLOW": "follows_count",
                        }
                        col = col_map.get(act_upper)
                        if col:
                            cursor.execute(
                                f"""
                                INSERT INTO daily_quota_history (date_utc, {col}, updated_at_utc)
                                VALUES (?, 1, ?)
                                ON CONFLICT(date_utc) DO UPDATE SET 
                                    {col} = {col} + 1,
                                    updated_at_utc = excluded.updated_at_utc
                                """,
                                (date_utc, now_utc),
                            )
                    elif status == "FAILED" and prev_status != "FAILED":
                        cursor.execute(
                            """
                            INSERT INTO daily_quota_history (date_utc, errors_count, updated_at_utc)
                            VALUES (?, 1, ?)
                            ON CONFLICT(date_utc) DO UPDATE SET 
                                errors_count = errors_count + 1,
                                updated_at_utc = excluded.updated_at_utc
                            """,
                            (date_utc, now_utc),
                        )

                    conn.commit()

                if status == "SUCCESS":
                    self._dedup_cache.add((str(tweet_id), act_upper))
                return True
            except Exception as e:
                logger.error(f"Failed to record social action: {e}")
                return False

    def get_daily_metrics(self, date_utc: Optional[str] = None) -> Dict[str, int]:
        """Fetches active counter totals for given date (defaults to current UTC day)."""
        target_date = date_utc or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM daily_quota_history WHERE date_utc = ? LIMIT 1",
                (target_date,),
            )
            row = cursor.fetchone()
            if not row:
                return {
                    "posts_count": 0,
                    "replies_count": 0,
                    "likes_count": 0,
                    "reposts_count": 0,
                    "follows_count": 0,
                    "errors_count": 0,
                }
            return {
                "posts_count": row["posts_count"],
                "replies_count": row["replies_count"],
                "likes_count": row["likes_count"],
                "reposts_count": row["reposts_count"],
                "follows_count": row["follows_count"],
                "errors_count": row["errors_count"],
            }

    def export_json_snapshot(self) -> Dict[str, Any]:
        """Generates a comprehensive JSON snapshot mirroring the state for git/HUD viewing."""
        today_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        daily_metrics = self.get_daily_metrics(today_utc)

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT tweet_id, action_type, author_handle, target_domain, audit_score, status, created_at_utc 
                FROM social_actions 
                ORDER BY id DESC LIMIT 50
                """
            )
            recent_actions = [dict(r) for r in cursor.fetchall()]

        snapshot = {
            "last_updated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "current_utc_date": today_utc,
            "today_metrics": daily_metrics,
            "total_cached_actions": len(self._dedup_cache),
            "recent_actions": recent_actions,
        }

        # Atomic file write to avoid corrupt partial reads
        tmp_file = self.json_export_path.with_suffix(".tmp")
        try:
            with open(tmp_file, "w", encoding="utf-8") as f:
                json.dump(snapshot, f, indent=2)
            tmp_file.replace(self.json_export_path)
        except Exception as e:
            logger.error(f"Error exporting JSON snapshot: {e}")
            if tmp_file.exists():
                try:
                    tmp_file.unlink()
                except Exception:
                    pass

        return snapshot

    def get_last_post_media_info(self) -> Optional[Dict[str, Any]]:
        """Retrieves media info (media_path, media_type) from the most recent successful or simulated post."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT tweet_id, metadata_json, created_at_utc 
                FROM social_actions 
                WHERE action_type IN ('POST', 'ORIGINAL_POST') 
                ORDER BY id DESC LIMIT 1
                """
            )
            row = cursor.fetchone()
            if not row:
                return None
            try:
                meta = json.loads(row["metadata_json"] or "{}")
                p = meta.get("media_path")
                t = meta.get("media_type")
                if p and not t:
                    ext = Path(p).suffix.lower()
                    t = "video" if ext in (".mp4", ".webm", ".mov", ".mkv") else "image"
                return {
                    "tweet_id": row["tweet_id"],
                    "media_path": p,
                    "media_type": t,
                    "created_at_utc": row["created_at_utc"],
                }
            except Exception:
                return None

    def get_recent_media_paths(self, limit: int = 20) -> List[str]:
        """Returns a list of recent media paths and basenames used in posts to prevent repetition."""
        recent: List[str] = []
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT metadata_json 
                FROM social_actions 
                WHERE action_type IN ('POST', 'ORIGINAL_POST') 
                ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            )
            for row in cursor.fetchall():
                try:
                    meta = json.loads(row["metadata_json"] or "{}")
                    p = meta.get("media_path")
                    if p:
                        recent.append(p)
                        recent.append(Path(p).name)
                except Exception:
                    continue
        return recent


@dataclass
class QuotaBudget:
    # Hourly Burst Limits
    max_hourly_posts: int = 1
    max_hourly_replies: int = 0  # Automated commenting/replies disabled to prevent platform flags
    max_hourly_likes: int = 6
    max_hourly_reposts: int = 2
    max_hourly_follows: int = 0  # Automated following disabled to prevent platform flags

    # Hard Daily Caps
    max_daily_posts: int = 2  # Scaled to twice a day (morning & evening cadence)
    max_daily_replies: int = 0  # Automated commenting/replies disabled

    max_daily_likes: int = 50
    max_daily_reposts: int = 10
    max_daily_follows: int = 0  # Automated following disabled

    # Minimum spacing between original posts in hours to distribute them across the day
    min_post_spacing_hours: float = 8.0


class SocialQuotaManager:
    """Calculates remaining action allowances per hour and per day."""

    def __init__(
        self,
        state_manager: SocialStateManager,
        budget: Optional[QuotaBudget] = None,
    ):
        self.state_manager = state_manager
        self.budget = budget or QuotaBudget()

        self.hourly_executed: Dict[str, int] = {
            "POST": 0,
            "REPLY": 0,
            "LIKE": 0,
            "REPOST": 0,
            "FOLLOW": 0,
        }
        self.current_cycle_hour: Optional[int] = None
        self.last_rollover_date: str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")

    def _get_now_utc(self) -> datetime.datetime:
        """Helper to get current UTC datetime, facilitating deterministic testing."""
        return datetime.datetime.now(datetime.timezone.utc)

    def reset_hourly_cycle(self):
        """Resets the hourly burst tracking for a new execution cycle."""
        now_utc = self._get_now_utc()
        self.current_cycle_hour = now_utc.hour
        for k in self.hourly_executed:
            self.hourly_executed[k] = 0

        today_utc = now_utc.strftime("%Y-%m-%d")
        if today_utc != self.last_rollover_date:
            logger.info(f"Midnight UTC rollover detected: {self.last_rollover_date} -> {today_utc}")
            self.last_rollover_date = today_utc

    def get_time_of_day_multiplier(self) -> float:
        """Enforces uniform 24/7 active pacing without artificial quiet or dormant windows."""
        return 1.0

    def can_perform(
        self,
        action_type: str,
        allow_dormant: bool = False,
        ignore_spacing: bool = False,
    ) -> bool:
        """Determines if a given action is permissible within both hourly and daily quotas."""
        act_upper = action_type.upper()
        if act_upper in ("ORIGINAL_POST", "POST"):
            norm = "POST"
            hourly_limit = self.budget.max_hourly_posts
            daily_limit = self.budget.max_daily_posts
            daily_key = "posts_count"
        elif act_upper in ("REPLY", "COMMENT"):
            return False
        elif act_upper == "LIKE":
            norm = "LIKE"
            hourly_limit = self.budget.max_hourly_likes
            daily_limit = self.budget.max_daily_likes
            daily_key = "likes_count"
        elif act_upper in ("REPOST", "RETWEET", "QUOTE"):
            norm = "REPOST"
            hourly_limit = self.budget.max_hourly_reposts
            daily_limit = self.budget.max_daily_reposts
            daily_key = "reposts_count"
        elif act_upper == "FOLLOW":
            return False
        else:
            return False

        multiplier = self.get_time_of_day_multiplier()
        if multiplier == 0.0:
            if not allow_dormant:
                return False
            multiplier = 0.6

        effective_hourly = max(1, int(round(hourly_limit * multiplier))) if hourly_limit > 0 else 0

        if self.hourly_executed.get(norm, 0) >= effective_hourly:
            return False

        daily_metrics = self.state_manager.get_daily_metrics()
        current_daily_count = daily_metrics.get(daily_key, 0)
        if current_daily_count >= daily_limit:
            return False

        if norm == "POST" and not ignore_spacing and self.budget.min_post_spacing_hours > 0:
            if hasattr(self.state_manager, "get_last_post_media_info"):
                last_post = self.state_manager.get_last_post_media_info()
                if last_post and last_post.get("created_at_utc"):
                    try:
                        last_ts = str(last_post["created_at_utc"])
                        if last_ts.endswith("Z"):
                            last_ts = last_ts[:-1] + "+00:00"
                        last_dt = datetime.datetime.fromisoformat(last_ts)
                        if last_dt.tzinfo is None:
                            last_dt = last_dt.replace(tzinfo=datetime.timezone.utc)
                        now_utc = self._get_now_utc()
                        elapsed_hours = (now_utc - last_dt).total_seconds() / 3600.0
                        if elapsed_hours < self.budget.min_post_spacing_hours:
                            logger.info(
                                f"Post spacing pacing: {elapsed_hours:.1f}h elapsed since last post "
                                f"(minimum {self.budget.min_post_spacing_hours}h required for 2/day cadence). Skipping POST."
                            )
                            return False
                    except Exception as e:
                        logger.warning(f"Error parsing last post timestamp: {e}")

        return True

    def record_hourly_action(self, action_type: str):
        """Increments in-memory hourly usage."""
        act_upper = action_type.upper()
        norm_map = {
            "ORIGINAL_POST": "POST",
            "POST": "POST",
            "REPLY": "REPLY",
            "COMMENT": "REPLY",
            "LIKE": "LIKE",
            "REPOST": "REPOST",
            "RETWEET": "REPOST",
            "QUOTE": "REPOST",
            "FOLLOW": "FOLLOW",
        }
        norm = norm_map.get(act_upper)
        if norm and norm in self.hourly_executed:
            self.hourly_executed[norm] += 1

    def get_status_summary(self) -> Dict[str, Any]:
        """Returns structured quota headroom snapshot."""
        daily = self.state_manager.get_daily_metrics()
        mult = self.get_time_of_day_multiplier()

        return {
            "time_of_day_band": "PEAK" if mult >= 1.0 else ("SHOULDER" if mult > 0.0 else "DORMANT"),
            "velocity_multiplier": mult,
            "min_post_spacing_hours": self.budget.min_post_spacing_hours,
            "hourly_executed": dict(self.hourly_executed),
            "hourly_limits": {
                "posts": self.budget.max_hourly_posts,
                "replies": self.budget.max_hourly_replies,
                "likes": self.budget.max_hourly_likes,
                "reposts": self.budget.max_hourly_reposts,
                "follows": self.budget.max_hourly_follows,
            },
            "daily_executed": daily,
            "daily_caps": {
                "posts": self.budget.max_daily_posts,
                "replies": self.budget.max_daily_replies,
                "likes": self.budget.max_daily_likes,
                "reposts": self.budget.max_daily_reposts,
                "follows": self.budget.max_daily_follows,
            },
        }


class BreakerState(str, Enum):
    CLOSED = "CLOSED"
    HALF_OPEN = "HALF_OPEN"
    OPEN = "OPEN"


class TriggerType(str, Enum):
    AUTH = "AUTH"
    CAPTCHA = "CAPTCHA"
    RATE_LIMIT = "RATE_LIMIT"
    NETWORK = "NETWORK"


@dataclass
class BreakerConfig:
    auth_cooldown_seconds: int = 86400
    captcha_cooldown_seconds: int = 10800
    rate_limit_cooldown_seconds: int = 3600
    network_base_cooldown_seconds: int = 300


class SocialCircuitBreaker:
    """Monitors platform responses, trips on anti-bot indicators, and sends alerts."""

    def __init__(
        self,
        state_manager: SocialStateManager,
        config: Optional[BreakerConfig] = None,
        webhook_dispatcher: Optional[WebhookDispatcher] = None,
    ):
        self.state_manager = state_manager
        self.config = config or BreakerConfig()
        self.webhook_dispatcher = webhook_dispatcher or WebhookDispatcher()

        self.state: BreakerState = BreakerState.CLOSED
        self.last_trip_time: float = 0.0
        self.current_cooldown: float = 0.0
        self.trip_reason: Optional[str] = None
        self.trip_type: Optional[TriggerType] = None
        self.consecutive_failures: int = 0

    def is_available(self) -> Tuple[bool, str]:
        """Checks whether the circuit breaker permits social actions."""
        now = time.time()
        if self.state == BreakerState.CLOSED:
            return True, "Nominal"

        if self.state == BreakerState.OPEN:
            elapsed = now - self.last_trip_time
            if elapsed >= self.current_cooldown:
                logger.info("Circuit breaker cooldown expired. Entering HALF_OPEN probe state.")
                self.state = BreakerState.HALF_OPEN
                return True, "Half-Open Probe Mode"
            else:
                remaining_s = int(self.current_cooldown - elapsed)
                return False, f"Circuit OPEN ({self.trip_type}): {remaining_s}s remaining"

        if self.state == BreakerState.HALF_OPEN:
            return True, "Half-Open Probe Active"

        return False, "Unknown Breaker State"

    def trip(self, trigger: TriggerType, reason: str):
        """Trips the circuit breaker into OPEN quarantine mode and emits alert."""
        self.state = BreakerState.OPEN
        self.last_trip_time = time.time()
        self.trip_type = trigger
        self.trip_reason = reason
        self.consecutive_failures += 1

        if trigger == TriggerType.AUTH:
            cooldown = self.config.auth_cooldown_seconds
        elif trigger == TriggerType.CAPTCHA:
            cooldown = self.config.captcha_cooldown_seconds
        elif trigger == TriggerType.RATE_LIMIT:
            base = self.config.rate_limit_cooldown_seconds
            cooldown = min(14400, base * (2 ** (self.consecutive_failures - 1)))
        elif trigger == TriggerType.NETWORK:
            base = self.config.network_base_cooldown_seconds
            cooldown = min(3600, base * (2 ** (self.consecutive_failures - 1)))
        else:
            cooldown = 1800

        jitter = random.uniform(-0.1, 0.1) * cooldown
        self.current_cooldown = max(60.0, cooldown + jitter)

        logger.critical(
            f"[CIRCUIT BREAKER TRIPPED] Type: {trigger.value} | Reason: {reason} | "
            f"Cooldown: {int(self.current_cooldown)}s"
        )

        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        try:
            with self.state_manager._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    INSERT INTO circuit_incidents
                    (breaker_type, status_entered, trigger_detail, cooldown_seconds, tripped_at_utc)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (trigger.value, "OPEN", reason, int(self.current_cooldown), now_utc),
                )
                conn.commit()
        except Exception as e:
            logger.error(f"Error persisting circuit incident: {e}")

        self._dispatch_webhook_alert(trigger, reason, int(self.current_cooldown))

    def record_probe_success(self):
        """Called when a probe in HALF_OPEN succeeds, restoring CLOSED state."""
        if self.state == BreakerState.HALF_OPEN:
            logger.info("Probe succeeded. Circuit Breaker restored to CLOSED (Nominal).")
            self.state = BreakerState.CLOSED
            self.consecutive_failures = 0
            self.trip_reason = None
            self.trip_type = None

    def reset(self):
        """Forces manual reset back to CLOSED nominal state."""
        self.state = BreakerState.CLOSED
        self.consecutive_failures = 0
        self.trip_reason = None
        self.trip_type = None
        self.current_cooldown = 0.0
        logger.info("Circuit breaker manually reset to CLOSED.")

    def _dispatch_webhook_alert(self, trigger: TriggerType, reason: str, cooldown_s: int):
        """Sends rich alert payload to Discord and Slack via WebhookDispatcher."""
        title = f"Orbit Security Social Sentinel: Circuit Tripped [{trigger.value}]"
        desc = (
            f"**Action Quarantined:** Social actions halted immediately.\n"
            f"**Reason:** `{reason}`\n"
            f"**Cooldown:** `{cooldown_s // 60}` minutes ({cooldown_s}s)\n"
            f"**Trigger Type:** `{trigger.value}`\n"
            f"**Timestamp:** `{datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}`"
        )

        embed = {
            "title": title,
            "description": desc,
            "color": 0xFF0033 if trigger in (TriggerType.AUTH, TriggerType.CAPTCHA) else 0xFFA500,
            "footer": {"text": "Project ORBIT Autonomous Sentinel"},
        }
        discord_payload = {"embeds": [embed]}
        slack_payload = {"text": f"*{title}*\n{desc}"}

        discord_url = os.getenv("DISCORD_WEBHOOK_URL", "")
        if discord_url:
            try:
                self.webhook_dispatcher.dispatch_webhook(discord_url, discord_payload)
            except Exception as e:
                logger.warning(f"Failed to dispatch Discord alert: {e}")

        slack_url = os.getenv("SLACK_WEBHOOK_URL", "")
        if slack_url:
            try:
                self.webhook_dispatcher.dispatch_webhook(slack_url, slack_payload)
            except Exception as e:
                logger.warning(f"Failed to dispatch Slack alert: {e}")
