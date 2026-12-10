//! Optional Prometheus metrics for a single-node instance.

use crate::store::Store;
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

pub struct Metrics {
    started: Instant,
    requests: AtomicU64,
    errors: AtomicU64,
    upload_bytes: AtomicU64,
    response_bytes: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            upload_bytes: AtomicU64::new(0),
            response_bytes: AtomicU64::new(0),
        }
    }
}

impl Metrics {
    pub fn request(&self, status: u16, response_bytes: u64) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        if status >= 400 {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
        self.response_bytes
            .fetch_add(response_bytes, Ordering::Relaxed);
    }

    pub fn uploaded(&self, bytes: u64) {
        self.upload_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn render(&self, store: &Store) -> String {
        let (objects, bytes, trash_objects, trash_bytes) = store.object_counts();
        format!(
            "# HELP s3lite_uptime_seconds Process uptime in seconds.\n\
             # TYPE s3lite_uptime_seconds gauge\n\
             s3lite_uptime_seconds {}\n\
             # HELP s3lite_requests_total Total HTTP requests.\n\
             # TYPE s3lite_requests_total counter\n\
             s3lite_requests_total {}\n\
             # HELP s3lite_request_errors_total HTTP requests with status >= 400.\n\
             # TYPE s3lite_request_errors_total counter\n\
             s3lite_request_errors_total {}\n\
             # HELP s3lite_upload_bytes_total Accepted object and part bytes.\n\
             # TYPE s3lite_upload_bytes_total counter\n\
             s3lite_upload_bytes_total {}\n\
             # HELP s3lite_response_bytes_total Response Content-Length bytes.\n\
             # TYPE s3lite_response_bytes_total counter\n\
             s3lite_response_bytes_total {}\n\
             # HELP s3lite_objects Active objects.\n\
             # TYPE s3lite_objects gauge\n\
             s3lite_objects {objects}\n\
             # HELP s3lite_object_bytes Active object bytes.\n\
             # TYPE s3lite_object_bytes gauge\n\
             s3lite_object_bytes {bytes}\n\
             # HELP s3lite_trash_objects Soft-deleted objects.\n\
             # TYPE s3lite_trash_objects gauge\n\
             s3lite_trash_objects {trash_objects}\n\
             # HELP s3lite_trash_bytes Soft-deleted object bytes.\n\
             # TYPE s3lite_trash_bytes gauge\n\
             s3lite_trash_bytes {trash_bytes}\n\
             # HELP s3lite_multipart_uploads In-progress multipart uploads.\n\
             # TYPE s3lite_multipart_uploads gauge\n\
             s3lite_multipart_uploads {}\n",
            self.started.elapsed().as_secs(),
            self.requests.load(Ordering::Relaxed),
            self.errors.load(Ordering::Relaxed),
            self.upload_bytes.load(Ordering::Relaxed),
            self.response_bytes.load(Ordering::Relaxed),
            store.upload_count(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_counters_and_store_gauges() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open_with_trash(root.path(), 1).unwrap();
        store.create_bucket("photos").unwrap();
        let metrics = Metrics::default();
        metrics.request(200, 12);
        metrics.request(404, 0);
        metrics.uploaded(12);
        let text = metrics.render(&store);
        assert!(text.contains("s3lite_requests_total 2"));
        assert!(text.contains("s3lite_request_errors_total 1"));
        assert!(text.contains("s3lite_upload_bytes_total 12"));
        assert!(text.contains("s3lite_objects 0"));
    }
}
