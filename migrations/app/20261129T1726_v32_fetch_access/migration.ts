#!/usr/bin/env -S node
import type { Contract as End } from '../../snapshots/1c139a621f5808474baef3fa92f26d63389740968ad6f2a70931db6a3c28df26/contract';
import endContract from '../../snapshots/1c139a621f5808474baef3fa92f26d63389740968ad6f2a70931db6a3c28df26/contract.json' with { type: 'json' };
import type { Contract as Start } from '../../snapshots/8fe6300f3d1bea1911efdd3e2d3e3abfc68114a413bcc5b28efc920386a6ea9a/contract';
import startContract from '../../snapshots/8fe6300f3d1bea1911efdd3e2d3e3abfc68114a413bcc5b28efc920386a6ea9a/contract.json' with { type: 'json' };
import { Migration, MigrationCLI, col, lit } from '@prisma/orm-postgres/migration';

export default class M extends Migration<Start, End> {
  override readonly startContractJson = startContract;
  override readonly endContractJson = endContract;

  override get operations() {
    return [
      this.addColumn({
        schema: 'public',
        table: 'AppUser',
        column: col('fetchAccess', 'text', {
          notNull: true,
          default: lit('none'),
          codecRef: { codecId: 'pg/text@1' },
        }),
      }),
    ];
  }
}

MigrationCLI.run(import.meta.url, M);
