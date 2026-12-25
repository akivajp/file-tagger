# file-tagger

フォルダを走査し、ファイルの情報（大きさ・更新日時・MIME タイプ・SHA-256）を SQLite に記録するスクリプトです。途中のフォルダ名をタグとして付け、内容が同じファイルを見つけます。

開発は止まっています。ファイルにタグを付けて管理する用途には、後から作った [tag-keeper](https://github.com/akivajp/tag-keeper) を使ってください。

## 使い方

`python-magic` を使うため、libmagic が必要です。

```sh
pip install python-magic logzero tqdm sqlalchemy pandas
python file-tagger.py import-rules examples/rules.json    # .git を対象から外す
python file-tagger.py scan <フォルダ>
python file-tagger.py find --duplicated                   # 内容が重複するファイル（100 バイト以上）
python file-tagger.py export-tags
```

データベースは `~/tmp/file-tagger.db` に作られます。`--database` で変えられます（サブコマンドの前に書きます）。
