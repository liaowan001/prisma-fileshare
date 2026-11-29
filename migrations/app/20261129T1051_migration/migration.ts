#!/usr/bin/env -S node
import type { Contract as End } from '../../snapshots/7cad36c212a0f49d8fdea2820581de7230872243490cc9b08fe122f869b5a905/contract';
import endContract from '../../snapshots/7cad36c212a0f49d8fdea2820581de7230872243490cc9b08fe122f869b5a905/contract.json' with { type: 'json' };
import type { Contract as Start } from '../../snapshots/f695a7ac3dfbdf929e81b131f755bcfa8e1b15799b5d762370e1a4b819c35c51/contract';
import startContract from '../../snapshots/f695a7ac3dfbdf929e81b131f755bcfa8e1b15799b5d762370e1a4b819c35c51/contract.json' with { type: 'json' };
import { Migration, MigrationCLI, col, primaryKey } from '@prisma/orm-postgres/migration';

export default class M extends Migration<Start, End> {
  override readonly startContractJson = startContract;
  override readonly endContractJson = endContract;

  override get operations() {
    return [
      this.dropColumn({ schema: 'public', table: 'Share', column: 'data' }),
      this.createTable({
        schema: 'public',
        table: 'SiteConfig',
        columns: [
          col('key', 'text', { notNull: true, codecRef: { codecId: 'pg/text@1' } }),
          col('value', 'text', { notNull: true, codecRef: { codecId: 'pg/text@1' } }),
        ],
        constraints: [primaryKey(['key'])],
      }),
    ];
  }
}

MigrationCLI.run(import.meta.url, M);
