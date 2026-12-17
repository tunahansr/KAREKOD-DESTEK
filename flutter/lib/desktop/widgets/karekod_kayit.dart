import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:get/get.dart';

bool _gosteriliyor = false;

/// Karekod DESTEK: kayıtlı değilse şube kodu, şifre ve bilgisayar adı ister.
Future<void> karekodKayitGerekirseGoster(BuildContext context) async {
  if (!isWindows || _gosteriliyor || bind.mainKarekodIsRegistered()) return;
  _gosteriliyor = true;
  try {
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (_) => const _KarekodKayitDialog(),
    );
  } finally {
    _gosteriliyor = false;
  }
}

class _KarekodKayitDialog extends StatefulWidget {
  const _KarekodKayitDialog();

  @override
  State<_KarekodKayitDialog> createState() => _KarekodKayitDialogState();
}

class _KarekodKayitDialogState extends State<_KarekodKayitDialog> {
  final _sube = TextEditingController();
  final _sifre = TextEditingController();
  final _pc = TextEditingController(text: bind.mainKarekodDefaultPcName());
  String _hata = '';
  bool _bekliyor = false;

  @override
  void dispose() {
    _sube.dispose();
    _sifre.dispose();
    _pc.dispose();
    super.dispose();
  }

  Future<void> _kaydet() async {
    if (_bekliyor) return;
    setState(() {
      _bekliyor = true;
      _hata = '';
    });
    final hata = await bind.mainKarekodRegister(
        subeKodu: _sube.text, sifre: _sifre.text, pcAdi: _pc.text);
    if (!mounted) return;
    if (hata.isEmpty) {
      Navigator.of(context).pop();
    } else {
      setState(() {
        _bekliyor = false;
        _hata = hata;
      });
    }
  }

  Widget _alan(String etiket, TextEditingController c,
      {bool gizli = false, bool odak = false}) {
    return TextField(
      controller: c,
      obscureText: gizli,
      autofocus: odak,
      enabled: !_bekliyor,
      decoration: InputDecoration(labelText: etiket),
      onSubmitted: (_) => _kaydet(),
    ).marginOnly(bottom: 12);
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('Bilgisayarı kaydet'),
      content: SizedBox(
        width: 360,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
                'Karekod Bilişim\'in verdiği şube kodunu ve şifresini girin.')
                .marginOnly(bottom: 12),
            _alan('Şube kodu', _sube, odak: true),
            _alan('Şube şifresi', _sifre, gizli: true),
            _alan('Bilgisayar adı', _pc),
            if (_hata.isNotEmpty)
              Text(_hata, style: const TextStyle(color: Colors.red)),
            if (_bekliyor)
              const Text('Kaydediliyor… Yönetici onayı istenirse "Evet" deyin.'),
          ],
        ),
      ),
      actions: [
        ElevatedButton(
          onPressed: _bekliyor ? null : _kaydet,
          child: const Text('Kaydet'),
        ),
      ],
    );
  }
}
