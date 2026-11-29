import node from "@prisma/composer/node";
import { bucket, compute } from "@prisma/composer-prisma-cloud";
import { postgres } from "@prisma/composer-prisma-cloud/orm";

import { appContract } from "./src/prisma/composer.ts";

export default compute({
  name: "app",
  deps: {
    database: postgres(appContract),
    store: bucket(),
  },
  build: node({ module: import.meta.url, entry: "./dist/server.mjs" }),
});
