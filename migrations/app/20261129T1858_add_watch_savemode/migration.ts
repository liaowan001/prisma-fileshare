#!/usr/bin/env -S node
import type { Contract as Start } from '../../snapshots/1c139a621f5808474baef3fa92f26d63389740968ad6f2a70931db6a3c28df26/contract';
import startContract from '../../snapshots/1c139a621f5808474baef3fa92f26d63389740968ad6f2a70931db6a3c28df26/contract.json' with { type: 'json' };
import type { Contract as End } from '../../snapshots/71f491ac0c643412e870f957468938fd3c5211660c1844f726ed3a5e6111674e/contract';
import endContract from '../../snapshots/71f491ac0c643412e870f957468938fd3c5211660c1844f726ed3a5e6111674e/contract.json' with { type: 'json' };
import { Migration, MigrationCLI, col, lit } from '@prisma/orm-postgres/migration';

export default class M extends Migration<Start, End> {
  override readonly startContractJson = startContract;
  override readonly endContractJson = endContract;

  override get operations() {
    return [
      this.addColumn({
        schema: 'public',
        table: 'WatchUrl',
        column: col('saveMode', 'text', {
          notNull: true,
          default: lit('overwrite'),
          codecRef: { codecId: 'pg/text@1' },
        }),
      }),
    ];
  }
}

MigrationCLI.run(import.meta.url, M);
