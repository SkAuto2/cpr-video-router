#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // stdout 专用于插件二进制 RPC 协议，禁止向 stdout 打印日志
    cpr_video_router::serve(tokio::io::stdin(), tokio::io::stdout()).await
}
