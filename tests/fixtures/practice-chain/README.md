`Practice.json` is `Practice.sol` compiled, so the tests need no compiler:

    forge build --root . --contracts . --out /tmp/out --optimize

and each contract's `bytecode.object` and `deployedBytecode.object` as `create` and `code`.
