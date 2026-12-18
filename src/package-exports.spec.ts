import { expect } from 'chai';
import { readFileSync } from 'fs';
import path from 'path';

describe('package.json exports', function () {
  // Once "exports" is present, TypeScript's node16/nodenext/bundler module
  // resolution ignores the top-level "types" field, so the rolled-up
  // declarations also have to be listed as a "types" condition. It needs to
  // be the first condition because conditions are matched in order.
  it('exposes the declarations through a leading "types" condition', function () {
    const pkg = JSON.parse(
      readFileSync(path.resolve(__dirname, '..', 'package.json'), 'utf8')
    );
    expect(Object.keys(pkg.exports)[0]).to.equal('types');
    expect(pkg.exports.types).to.equal(pkg.types);
  });
});
