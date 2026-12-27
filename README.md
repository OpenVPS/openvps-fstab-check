# openvps-fstab-check

أداة بتفحص `/etc/fstab` قبل ما تعمل reboot وتلاقي السيرفر طلع ناقص: عدد حقول غلط، mount point مش absolute، نفس الـ mount point مرتين، UUID بايظ، نوع filesystem مش معروف، `ro` و`rw` مع بعض، mount شبكة من غير `nofail`، و`nofail` على الـ root. بايثون 3 بدون مكتبات.

Checks an `/etc/fstab` before the next reboot finds it: a line with the wrong number of fields, a mount point that is not absolute, the same mount point twice, a malformed UUID, an unknown filesystem type, `ro` and `rw` together, a network mount without `nofail`, `nofail` on the root filesystem, and dump or pass fields that are not 0, 1 or 2. Pure Python 3, no dependencies.

## التثبيت / Install

```bash
git clone https://github.com/OpenVPS/openvps-fstab-check.git
cd openvps-fstab-check
```

## الاستخدام / Usage

```bash
# افحص الـ fstab
python3 fstab_check.py /etc/fstab

# كمان اتأكد إن كل mount point موجود على القرص
python3 fstab_check.py /etc/fstab --root /

# من غير ما تفتح ملف
cat /etc/fstab | python3 fstab_check.py -

# JSON للماكينة
python3 fstab_check.py /etc/fstab --json
```

مثال مخرجات / Example output:

```text
/etc/fstab
  line 1    HIGH   bad-uuid               UUID 'notauuid' is not a valid filesystem UUID
  line 3    HIGH   bad-mountpoint         mount point 'data' is not an absolute path
  line 4    HIGH   conflicting-options    both ro and rw are set, so which one wins depends on order
  line 6    HIGH   bad-pass-field         pass field '5' must be 0, 1 or 2
  line 2    MEDIUM relative-device        device 'sda1' is not an absolute path, a UUID or a label
  line 5    MEDIUM network-no-nofail      a network mount without nofail can hang the boot when the server is away
  line 10   LOW    unknown-fstype         filesystem type 'myfs' is not one this check knows

summary: 4 high, 2 medium, 1 low
FAILED: findings at the high level
```

## إيه اللي بيتفحص / What it checks

| الخطورة / Severity | القاعدة / Rule | إيه المشكلة / What it catches |
| --- | --- | --- |
| high | `field-count` | مش 6 حقول (device, mount point, type, options, dump, pass) / not six fields |
| high | `bad-uuid` | `UUID=` مش بالشكل الصح / a UUID that is not a valid filesystem UUID |
| high | `empty-label` | `LABEL=` أو `PARTUUID=` من غير قيمة / a label with no value |
| high | `bad-mountpoint` | mount point مش بيبدأ بـ `/` / a mount point that is not absolute |
| high | `duplicate-mountpoint` | نفس الـ mount point على سطر تاني / the same mount point twice |
| high | `conflicting-options` | `ro` و`rw` مع بعض / both ro and rw set |
| high | `root-nofail` | `nofail` على `/` / nofail on the root filesystem |
| high | `bad-dump-field` | dump مش 0 أو 1 / dump field not 0 or 1 |
| high | `bad-pass-field` | pass مش 0 أو 1 أو 2 / pass field not 0, 1 or 2 |
| medium | `relative-device` | device مش absolute ولا UUID ولا label / a device that is not a path, UUID or label |
| medium | `network-no-nofail` | mount شبكة من غير `nofail` / a network mount that can hang the boot |
| medium | `network-no-netdev` | من غير `_netdev` / a network mount that can mount before the network |
| medium | `bind-source` | bind mount من غير مسار / a bind mount without a directory as its device |
| medium | `no-options` | خانة الـ options فاضية / an empty options field |
| medium | `missing-mountpoint` | الـ mount point مش موجود تحت `--root` / the mount point is not a directory under `--root` |
| low | `unknown-fstype` | نوع filesystem مش معروف / a filesystem type the check does not know |
| low | `pass-on-network` | pass على mount شبكة / fsck pass set on a network mount |
| low | `pass-on-swap` | pass على swap / fsck pass set on swap |
| low | `swap-mountpoint` | swap على مسار مش `none` / swap on a path instead of none |
| low | `empty-fstab` | مفيش ولا سطر mount / no mount entries at all |

بيتخطى / It skips: سطور التعليقات، والمسافات المتكررة، والـ `\040` في المسارات (بيقراها كمسافة زي الـ kernel)، والأجهزة الوهمية زي `proc` و`tmpfs` و`none`.

## إسكات قاعدة / Silencing a rule

```text
# openvps-ignore root-nofail
# openvps-ignore pass-on-network, unknown-fstype
# openvps-ignore all
```

سطر تعليق لوحده، ويسكت القواعد اللي بعده في الملف كله / a comment line on its own; it silences the named rules for the whole file.

## الخيارات / Options

- `--root DIR`: كمان اتأكد إن كل mount point موجود كـ directory تحت المسار ده / also check each mount point exists under this directory.
- `--fail-on high|any|none`: إمتى يفشل الأمر (الافتراضي `high`) / what fails the run.
- `--json`: مخرجات JSON فيها `file`, `findings`, `summary`, `failed`.

## أكواد الخروج / Exit codes

- `0`: مفيش findings على المستوى المطلوب / nothing at the chosen level.
- `1`: فيه findings بالخطورة المطلوبة / findings at the chosen severity.
- `2`: الملف مش مقروء / the file cannot be read.

## الترخيص / License

MIT
