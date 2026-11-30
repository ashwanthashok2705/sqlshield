# Security and safe use

SQLShield is an academic inspection and controlled-prevention project. Production deployment is **NO-GO**; current limitations are documented in README and the learning guide. Use only inputs and applications you are authorized to inspect. Do not execute sample attack strings against unrelated systems.

Do not disclose credentials, tokens, private input data, database dumps or infrastructure details in public issues. Contact the maintainer through [the author's GitHub profile](https://github.com/ashwanthashok2705) to arrange an appropriate private disclosure channel before sending sensitive evidence. No guaranteed security-response SLA, bug-bounty program or certification is offered.

Never load unknown joblib/pickle artifacts. Obtain an authorized package and verify trusted manifest/file identities and dependency compatibility before deserialization. Never reuse public test markers as credentials. Generate independent private configuration values and retain parameterized SQL/least-privilege controls regardless of detector verdict.
