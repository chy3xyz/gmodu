Package {
    name: "gmodu"
    version: "0.3.0"
    entry: "src/cli/gmodu.grace"
    caps: [.Stdio, .FsRead, .FsWrite, .NetListen, .NetHttp, .NetTcp, .Clock, .Env, .Db, .Async]
    test_caps: [.Stdio, .FsRead, .FsWrite, .NetListen, .NetHttp, .NetTcp, .Clock, .Env, .Db, .Async]
    deps: {
        "std": Dep { source: .Std, caps: [] }
    }
}
