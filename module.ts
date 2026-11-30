import { appRoot } from "@prisma/composer";
import { bucket } from "@prisma/composer-prisma-cloud";
import { postgres } from "@prisma/composer-prisma-cloud/orm";

import { appContract } from "./src/prisma/composer.ts";
import app from "./service.ts";

export default appRoot("prisma-fileshare", ({ provision }) => {
  const database = provision(
    postgres({
      name: "database",
      contract: appContract,
      config: "./prisma.config.ts",
    }),
    { id: "database" },
  );
  const store = provision(bucket({ name: "uploads" }), { id: "uploads" });

  provision(app, { deps: { database, store } });
});
