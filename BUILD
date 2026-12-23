package(default_visibility = ["//visibility:public"])

java_library(
    name = "scraphost_common",
    srcs = glob(["src/scraphost/common/*.java"]),
    resources = ["scraphost-ver.txt"],
    deps = [
        "@maven//:com_fasterxml_jackson_core_jackson_annotations",
        "@maven//:com_fasterxml_jackson_core_jackson_core",
        "@maven//:com_fasterxml_jackson_core_jackson_databind",
        "@maven//:org_bouncycastle_bcpkix_jdk18on",
        "@maven//:org_bouncycastle_bcprov_jdk18on",
    ],
)

java_library(
    name = "scraphost_server",
    srcs = glob(["src/scraphost/server/*.java"]),
    resources = ["createtables.sql"],
    deps = [
        ":scraphost_common",
        "@maven//:com_fasterxml_jackson_core_jackson_databind",
        "@maven//:org_commonmark_commonmark",
        "@maven//:org_eclipse_jetty_http2_jetty_http2_server",
        "@maven//:org_eclipse_jetty_jetty_alpn_java_server",
        "@maven//:org_eclipse_jetty_jetty_alpn_server",
        "@maven//:org_eclipse_jetty_jetty_http",
        "@maven//:org_eclipse_jetty_jetty_io",
        "@maven//:org_eclipse_jetty_jetty_server",
        "@maven//:org_eclipse_jetty_jetty_util",
        "@maven//:org_shredzone_acme4j_acme4j_client",
        "@maven//:org_slf4j_slf4j_api",
        "@maven//:org_xerial_sqlite_jdbc",
        "@maven//:software_amazon_awssdk_auth",
        "@maven//:software_amazon_awssdk_aws_core",
        "@maven//:software_amazon_awssdk_regions",
        "@maven//:software_amazon_awssdk_route53",
        "@maven//:software_amazon_awssdk_sdk_core",
    ],
)

java_library(
    name = "scraphost_client",
    srcs = glob(["src/scraphost/client/*.java"]),
    resource_strip_prefix = "resources",
    resources = ["resources/scraphost-icon-256.png"],
    deps = [
        ":scraphost_common",
        "@maven//:com_formdev_flatlaf",
        "@maven//:org_commonmark_commonmark",
        "@maven//:org_eclipse_jetty_http2_jetty_http2_server",
        "@maven//:org_eclipse_jetty_jetty_alpn_java_server",
        "@maven//:org_eclipse_jetty_jetty_alpn_server",
        "@maven//:org_eclipse_jetty_jetty_http",
        "@maven//:org_eclipse_jetty_jetty_io",
        "@maven//:org_eclipse_jetty_jetty_server",
        "@maven//:org_eclipse_jetty_jetty_util",
        "@maven//:org_shredzone_acme4j_acme4j_client",
        "@maven//:org_slf4j_slf4j_api",
    ],
)

java_binary(
    name = "ScrapHostServer",
    main_class = "scraphost.server.ScrapHostServerMain",
    runtime_deps = [
        ":scraphost_server",
        "@maven//:org_slf4j_slf4j_simple",
    ],
)

java_binary(
    name = "ScrapHostAdmin",
    main_class = "scraphost.server.ScrapHostAdminCli",
    runtime_deps = [
        ":scraphost_server",
        "@maven//:org_slf4j_slf4j_simple",
    ],
)

java_binary(
    name = "ScrapHostClient",
    main_class = "scraphost.client.ScrapHostClientMain",
    runtime_deps = [
        ":scraphost_client",
        "@maven//:org_slf4j_slf4j_simple",
    ],
)

java_test(
    name = "CommonTest",
    size = "small",
    srcs = ["test/scraphost/common/CommonTest.java"],
    test_class = "scraphost.common.CommonTest",
    deps = [
        ":scraphost_common",
        "@maven//:junit_junit",
    ],
)

java_test(
    name = "ServerMonolithTest",
    size = "small",
    srcs = ["test/scraphost/server/ServerMonolithTest.java"],
    test_class = "scraphost.server.ServerMonolithTest",
    deps = [
        ":scraphost_common",
        ":scraphost_server",
        "@maven//:junit_junit",
        "@maven//:org_eclipse_jetty_jetty_http",
        "@maven//:org_eclipse_jetty_jetty_io",
        "@maven//:org_eclipse_jetty_jetty_server",
        "@maven//:org_eclipse_jetty_jetty_util",
        "@maven//:org_slf4j_slf4j_simple",
    ],
)

java_test(
    name = "ClientIntegrationTest",
    size = "small",
    srcs = ["test/scraphost/client/ClientIntegrationTest.java"],
    jvm_flags = ["-Djdk.httpclient.allowRestrictedHeaders=host"],
    test_class = "scraphost.client.ClientIntegrationTest",
    deps = [
        ":scraphost_client",
        ":scraphost_common",
        ":scraphost_server",
        "@maven//:junit_junit",
        "@maven//:org_slf4j_slf4j_simple",
    ],
)
