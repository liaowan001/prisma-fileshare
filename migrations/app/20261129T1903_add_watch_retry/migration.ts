#!/usr/bin/env -S node
import type { Contract as Start } from '../../snapshots/71f491ac0c643412e870f957468938fd3c5211660c1844f726ed3a5e6111674e/contract';
import startContract from '../../snapshots/71f491ac0c643412e870f957468938fd3c5211660c1844f726ed3a5e6111674e/contract.json' with { type: 'json' };
import type { Contract as End } from '../../snapshots/e235bc2bc54a3d1996bc7703deba318e335826d8b95385bb4531e57540b20c5d/contract';
import endContract from '../../snapshots/e235bc2bc54a3d1996bc7703deba318e335826d8b95385bb4531e57540b20c5d/contract.json' with { type: 'json' };
import { Migration, MigrationCLI, col } from '@prisma/orm-postgres/migration';

export default class M extends Migration<Start, End> {
  override readonly startContractJson = startContract;
  override readonly endContractJson = endContract;

  override get operations() {
    return [
      this.addColumn({
        schema: 'public',
        table: 'WatchUrl',
        column: col('retryEveryMin', 'int4', { codecRef: { codecId: 'pg/int4@1' } }),
      }),
      this.addColumn({
        schema: 'public',
        table: 'WatchUrl',
        column: col('retryForHours', 'float8', { codecRef: { codecId: 'pg/float8@1' } }),
      }),
      this.addColumn({
        schema: 'public',
        table: 'WatchUrl',
        column: col('retryStartedAt', 'timestamptz(3)', {
          codecRef: { codecId: 'pg/timestamptz-date@1', typeParams: { precision: 3 } },
        }),
      }),
    ];
  }
}

MigrationCLI.run(import.meta.url, M);
