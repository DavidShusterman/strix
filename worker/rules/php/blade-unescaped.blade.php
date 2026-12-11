<div class="search">
  <!-- ruleid: 8200.php.blade-unescaped-request-data -->
  <h1>Results for {!! request('q') !!}</h1>
  <!-- ruleid: 8200.php.blade-unescaped-request-data -->
  <input name="email" value="{!! old('email') !!}">
  <!-- ruleid: 8200.php.blade-unescaped-request-data -->
  <p>{!! $_GET['msg'] !!}</p>
  <!-- ok: 8200.php.blade-unescaped-request-data -->
  <h1>Results for {{ request('q') }}</h1>
  <!-- ok: 8200.php.blade-unescaped-request-data -->
  <div>{!! $post->rendered_html !!}</div>
  <!-- ok: 8200.php.blade-unescaped-request-data -->
  <input name="email" value="{{ old('email') }}">
  <!-- ok: 8200.php.blade-unescaped-request-data -->
  <p>{!! $footer !!} and {{ request('page') }}</p>
</div>
