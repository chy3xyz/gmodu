Package {
    name: "gmodu"
    version: "0.3.1"
    entry: "src/cli/gmodu.grace"
    caps: [.Stdio, .FsRead, .FsWrite, .NetListen, .NetHttp, .NetTcp, .Clock, .Env]
    test_caps: [.Stdio, .FsRead, .FsWrite, .NetListen, .NetHttp, .NetTcp, .Clock, .Env]
    ffi: .Deny
    deps: {
        "std": Dep { source: .Std, caps: [] }
    }
}
