use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    response::Response,
};

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/frontend_assets.rs"));
}

fn asset(path: &str) -> Option<&'static [u8]> {
    embedded::ASSETS
        .iter()
        .find_map(|(key, contents)| (*key == path).then_some(*contents))
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "webmanifest" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn response(path: &str, contents: &'static [u8], head: bool) -> Response {
    let cache =
        if path.ends_with(".html") || path.ends_with(".json") || path.ends_with(".webmanifest") {
            "no-cache"
        } else if path.starts_with("_nuxt/") {
            "public, max-age=31536000, immutable"
        } else {
            "public, max-age=3600"
        };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type(path))
        .header(header::CACHE_CONTROL, cache)
        .body(if head {
            Body::empty()
        } else {
            Body::from(contents)
        })
        .expect("static response headers are valid")
}

pub async fn api_not_found(request: Request<Body>) -> Response {
    (
        StatusCode::NOT_FOUND,
        axum::Json(serde_json::json!({
            "error": "not found",
            "method": request.method().as_str(),
            "path": request.uri().path(),
        })),
    )
        .into_response()
}

pub async fn serve(request: Request<Body>) -> Response {
    let method = request.method();
    if method != axum::http::Method::GET && method != axum::http::Method::HEAD {
        return StatusCode::NOT_FOUND.into_response();
    }
    let uri_path = request.uri().path();
    let path = uri_path.trim_start_matches('/').trim_end_matches('/');
    if path.contains('\\') || path.split('/').any(|part| part == "..") {
        return StatusCode::NOT_FOUND.into_response();
    }

    if path == "api" || path.starts_with("api/") {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({
                "error": "not found",
                "method": request.method().as_str(),
                "path": uri_path,
            })),
        )
            .into_response();
    }

    if let Some(contents) = asset(path) {
        return response(path, contents, method == axum::http::Method::HEAD);
    }

    let is_page = path.is_empty() || !path.rsplit('/').next().unwrap_or("").contains('.');
    if is_page {
        if !path.is_empty() {
            let index_path = format!("{path}/index.html");
            if let Some(contents) = asset(&index_path) {
                return response(&index_path, contents, method == axum::http::Method::HEAD);
            }
        }
        if let Some(contents) = asset("200.html") {
            return response("200.html", contents, method == axum::http::Method::HEAD);
        }
    }

    StatusCode::NOT_FOUND.into_response()
}

use axum::response::IntoResponse;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;

    #[test]
    fn generated_ui_is_embedded() {
        assert!(asset("200.html").is_some());
        assert!(asset("_nuxt/builds/latest.json").is_some());
        assert!(embedded::ASSETS.len() > 10);
    }

    #[tokio::test]
    async fn serves_static_assets_and_spa_routes() {
        let request = Request::builder()
            .uri("/_nuxt/builds/latest.json")
            .body(Body::empty())
            .unwrap();
        let static_response = serve(request).await;
        assert_eq!(static_response.status(), StatusCode::OK);
        assert_eq!(
            static_response.headers()[header::CONTENT_TYPE],
            "application/json; charset=utf-8"
        );

        let request = Request::builder()
            .uri("/domains/123")
            .body(Body::empty())
            .unwrap();
        let page_response = serve(request).await;
        assert_eq!(page_response.status(), StatusCode::OK);
        assert_eq!(
            page_response.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );

        let request = Request::builder()
            .uri("/missing.js")
            .body(Body::empty())
            .unwrap();
        assert_eq!(serve(request).await.status(), StatusCode::NOT_FOUND);

        let request = Request::builder()
            .uri("/api/v1/not-found")
            .body(Body::empty())
            .unwrap();
        let api_response = serve(request).await;
        assert_eq!(api_response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            api_response.headers()[header::CONTENT_TYPE],
            "application/json"
        );

        let request = Request::builder()
            .uri("/login/")
            .body(Body::empty())
            .unwrap();
        assert_eq!(serve(request).await.status(), StatusCode::OK);
    }
}
