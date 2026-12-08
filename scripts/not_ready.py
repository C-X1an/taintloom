#!/usr/bin/env python3
import json,sys
print(json.dumps({'status':'NOT RUN','gate':' '.join(sys.argv[1:]),'reason':'Full source implementation or supported external verification has not yet been completed. Replace this gate only with genuine corresponding tests.'}))
raise SystemExit(3)
