use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let schema = "proto/netqmon/v1/telemetry.proto";
    println!("cargo:rerun-if-changed={schema}");

    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    let mut config = prost_build::Config::new();
    config.protoc_executable(protoc);
    config.skip_debug(["netqmon.v1.SamplePacket"]);
    for name in ["Direction", "FlowLifecycle", "FlowScope"] {
        config.enum_attribute(
            format!(".netqmon.v1.{name}"),
            "#[derive(serde::Serialize, serde::Deserialize)]",
        );
    }
    let quality = "proto/netqmon/v1/quality.proto";
    println!("cargo:rerun-if-changed={quality}");
    for name in ["QualityTarget", "QualitySettings"] {
        config.type_attribute(format!(".netqmon.v1.{name}"), "#[derive(serde::Serialize, serde::Deserialize)] #[serde(default, deny_unknown_fields)]");
    }
    config.compile_protos(&[schema, quality], &["proto"])?;
    Ok(())
}
