window.addEventListener("load", function () {
  window.ui = SwaggerUIBundle({
    url: "/api/v1/docs/doc.json",
    deepLinking: true,
    docExpansion: "list",
    dom_id: "#swagger-ui",
    persistAuthorization: false,
    validatorUrl: null,
    presets: [
      SwaggerUIBundle.presets.apis,
      SwaggerUIStandalonePreset,
    ],
    plugins: [
      SwaggerUIBundle.plugins.DownloadUrl,
    ],
    layout: "StandaloneLayout",
    defaultModelsExpandDepth: 1,
  });
});
