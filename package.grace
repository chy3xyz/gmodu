Package {
    name: "gmodu"
    version: "0.5.0"
    entry: "src/cli/gmodu.grace"
    caps: [.Stdio, .FsRead, .FsWrite, .NetListen, .NetHttp, .NetTcp, .Clock, .Env]
    test_caps: [.Stdio, .FsRead, .FsWrite, .NetListen, .NetHttp, .NetTcp, .Clock, .Env]
    ffi: .Deny
    deps: {
        "std": Dep { source: .Std, caps: [] }
    }
}
