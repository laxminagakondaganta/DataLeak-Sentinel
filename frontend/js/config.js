const isLocalEnvironment = ["localhost", "127.0.0.1"].includes(
    window.location.hostname
);

window.DLS_CONFIG = {
    API_BASE_URLS: {
        demo: "https://dataleak-sentinel-demo.onrender.com/api/v1",
        private: "https://dataleak-sentinel-private.onrender.com/api/v1"
    },

    DEFAULT_ENVIRONMENT: "demo",
    ALLOW_PRIVATE_ENVIRONMENT: true
};
