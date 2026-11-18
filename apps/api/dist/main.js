"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
require("reflect-metadata");
const core_1 = require("@nestjs/core");
const app_module_1 = require("./app.module");
async function bootstrap() {
    const app = await core_1.NestFactory.create(app_module_1.AppModule);
    app.enableShutdownHooks();
    await app.listen(Number(process.env.API_PORT ?? 4000), process.env.API_HOST ?? "0.0.0.0");
}
bootstrap().catch((err) => {
    // eslint-disable-next-line no-console
    console.error("Failed to start API", err);
    process.exit(1);
});
//# sourceMappingURL=main.js.map